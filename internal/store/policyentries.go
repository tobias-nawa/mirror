// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// EntryList names one of the lists of policy entries that an admin adds in the database: the deny entries or the
// allow entries (docs/concepts/04-policy-model.md, "Entries and exemptions").
type EntryList uint8

// The lists of policy entries.
const (
	DenyEntries EntryList = iota + 1
	AllowEntries
)

// The levels of a policy entry: a package type or a mirror.
const (
	LevelType   = "type"
	LevelMirror = "mirror"
)

// table is the table of the list. The name never comes from a caller, so it can go into the text of a query.
func (l EntryList) table() (string, error) {
	switch l {
	case DenyEntries:
		return "deny_entries", nil
	case AllowEntries:
		return "allow_entries", nil
	}
	return "", fmt.Errorf("unknown list of policy entries %d", l)
}

// PolicyEntry is one deny or allow entry of the database. The store checks the form that the schema fixes; the
// caller checks the name and the version by the rules of the package type.
type PolicyEntry struct {
	ID int64
	// Level is LevelType or LevelMirror; Scope is the package type or the name of the mirror.
	Level, Scope string
	Package      string
	// Version is one exact version, or empty for every version.
	Version string
	Reason  string
	// CreatedBy is the actor that added the entry, in the form of the audit log; CreatedAt is the time of the call.
	CreatedBy string
	CreatedAt time.Time
}

func (e PolicyEntry) check() error {
	switch {
	case e.Level != LevelType && e.Level != LevelMirror:
		return errors.New("a policy entry is on a package type or on a mirror")
	case e.Scope == "" || e.Package == "" || e.Reason == "" || e.CreatedBy == "":
		return errors.New("a policy entry needs a scope, a package, a reason, and the actor that added it")
	case e.CreatedAt.IsZero():
		return errors.New("a policy entry needs the time it was added")
	}
	return checkTime("the time of the policy entry", e.CreatedAt)
}

const entryColumns = "id, level, scope, package, ifnull(version, ''), reason, created_by, created_at"

// AddPolicyEntry adds e to list and returns it with its id. The schema refuses an entry whose level, scope,
// package, and version another entry of the list has.
func (a *Agreed) AddPolicyEntry(ctx context.Context, list EntryList, e PolicyEntry) (PolicyEntry, error) {
	table, err := list.table()
	if err != nil {
		return PolicyEntry{}, err
	}
	if err := e.check(); err != nil {
		return PolicyEntry{}, err
	}
	var version any
	if e.Version != "" {
		version = e.Version
	}
	res, err := a.tx.ExecContext(ctx, "INSERT INTO "+table+
		" (level, scope, package, version, reason, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
		e.Level, e.Scope, e.Package, version, e.Reason, e.CreatedBy, micros(e.CreatedAt))
	if err != nil {
		return PolicyEntry{}, fmt.Errorf("add an entry to %s: %w", table, err)
	}
	if e.ID, err = res.LastInsertId(); err != nil {
		return PolicyEntry{}, fmt.Errorf("add an entry to %s: %w", table, err)
	}
	e.CreatedAt = fromMicros(micros(e.CreatedAt))
	return e, nil
}

// RemovePolicyEntry removes the entry id from list. It returns an error that wraps ErrNotFound when the list has no
// such entry.
func (a *Agreed) RemovePolicyEntry(ctx context.Context, list EntryList, id int64) error {
	table, err := list.table()
	if err != nil {
		return err
	}
	res, err := a.tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("remove entry %d from %s: %w", id, table, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("remove entry %d from %s: %w", id, table, err)
	}
	if n == 0 {
		return fmt.Errorf("entry %d of %s: %w", id, table, ErrNotFound)
	}
	return nil
}

// PolicyEntry returns the entry id of list in the transaction of a, or an error that wraps ErrNotFound.
func (a *Agreed) PolicyEntry(ctx context.Context, list EntryList, id int64) (PolicyEntry, error) {
	return readEntry(ctx, a.tx, list, id)
}

// PolicyEntries returns the entries of list in the transaction of a, as Store.PolicyEntries does.
func (a *Agreed) PolicyEntries(ctx context.Context, list EntryList, ofType, mirror string) ([]PolicyEntry, error) {
	return readEntries(ctx, a.tx, list, ofType, mirror)
}

// PolicyEntry returns the entry id of list, or an error that wraps ErrNotFound.
func (s *Store) PolicyEntry(ctx context.Context, list EntryList, id int64) (PolicyEntry, error) {
	return readEntry(ctx, s.db, list, id)
}

// PolicyEntries returns the entries of list on the package type ofType and on the mirror, ordered by id. Empty
// ofType and mirror return every entry of the list. The core reads them on every package request, so an entry is in
// force from the request after its commit.
func (s *Store) PolicyEntries(ctx context.Context, list EntryList, ofType, mirror string) ([]PolicyEntry, error) {
	return readEntries(ctx, s.db, list, ofType, mirror)
}

func readEntry(ctx context.Context, q queryer, list EntryList, id int64) (PolicyEntry, error) {
	table, err := list.table()
	if err != nil {
		return PolicyEntry{}, err
	}
	e, err := scanEntry(q.QueryRowContext(ctx, "SELECT "+entryColumns+" FROM "+table+" WHERE id = ?", id))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return PolicyEntry{}, fmt.Errorf("entry %d of %s: %w", id, table, ErrNotFound)
	case err != nil:
		return PolicyEntry{}, fmt.Errorf("read entry %d of %s: %w", id, table, err)
	}
	return e, nil
}

func readEntries(ctx context.Context, q queryer, list EntryList, ofType, mirror string) ([]PolicyEntry, error) {
	table, err := list.table()
	if err != nil {
		return nil, err
	}
	query, args := "SELECT "+entryColumns+" FROM "+table, []any{}
	if ofType != "" || mirror != "" {
		query += " WHERE (level = 'type' AND scope = ?) OR (level = 'mirror' AND scope = ?)"
		args = append(args, ofType, mirror)
	}
	rows, err := q.QueryContext(ctx, query+" ORDER BY id", args...)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", table, err)
	}
	defer rows.Close()
	var out []PolicyEntry
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", table, err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", table, err)
	}
	return out, nil
}

func scanEntry(row interface{ Scan(...any) error }) (PolicyEntry, error) {
	var e PolicyEntry
	var at int64
	if err := row.Scan(&e.ID, &e.Level, &e.Scope, &e.Package, &e.Version, &e.Reason, &e.CreatedBy, &at); err != nil {
		return PolicyEntry{}, err
	}
	e.CreatedAt = fromMicros(at)
	return e, nil
}
