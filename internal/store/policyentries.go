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
	// Level is LevelType or LevelMirror; Scope is the package type or the name of the mirror. Type is the package
	// type: Scope on a package type, the type of the mirror when the entry was added on a mirror.
	Level, Scope, Type string
	Package            string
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
	case e.Scope == "" || e.Type == "" || e.Package == "" || e.Reason == "" || e.CreatedBy == "":
		return errors.New("a policy entry needs a scope, a package type, a package, a reason, and the actor that " +
			"added it")
	case e.Level == LevelType && e.Type != e.Scope:
		return errors.New("a policy entry on a package type has that type")
	case e.CreatedAt.IsZero():
		return errors.New("a policy entry needs the time it was added")
	}
	return checkTime("the time of the policy entry", e.CreatedAt)
}

const entryColumns = "id, level, scope, type, package, ifnull(version, ''), reason, created_by, created_at"

// MaxEntriesPerScope is the most entries one list holds on one package type or on one mirror. The core keeps the
// entries of a mirror in memory and builds its policy from them after every change, so the number is bounded; the
// schema refuses more as well. Starting value.
const MaxEntriesPerScope = 10000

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
		" (level, scope, type, package, version, reason, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		e.Level, e.Scope, e.Type, e.Package, version, e.Reason, e.CreatedBy, micros(e.CreatedAt))
	if err == nil {
		e.ID, err = res.LastInsertId()
	}
	if err == nil {
		err = a.countEntryChange(ctx)
	}
	if err != nil {
		return PolicyEntry{}, fmt.Errorf("add an entry to %s: %w", table, err)
	}
	e.CreatedAt = fromMicros(micros(e.CreatedAt))
	return e, nil
}

// countEntryChange reads the count of entry changes that the triggers of the insert or delete just raised, so
// WriteAgreed hands it to the store after the commit.
func (a *Agreed) countEntryChange(ctx context.Context) error {
	return a.tx.QueryRowContext(ctx, "SELECT n FROM policy_entry_changes").Scan(&a.entryChanges)
}

// CountPolicyEntries returns the number of entries of list on the level and scope, in the transaction of a.
func (a *Agreed) CountPolicyEntries(ctx context.Context, list EntryList, level, scope string) (int, error) {
	table, err := list.table()
	if err != nil {
		return 0, err
	}
	var n int
	err = a.tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE level = ? AND scope = ?", level, scope).
		Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count %s: %w", table, err)
	}
	return n, nil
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
	if err := a.countEntryChange(ctx); err != nil {
		return fmt.Errorf("remove entry %d from %s: %w", id, table, err)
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

// PolicyEntries returns the entries of list on the package type ofType and on the mirror, ordered by id, whatever
// the type of an entry on the mirror is. Empty ofType and mirror return every entry of the list. The core reads them
// after every change that EntryChanges counts.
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
	if err := row.Scan(&e.ID, &e.Level, &e.Scope, &e.Type, &e.Package, &e.Version, &e.Reason, &e.CreatedBy,
		&at); err != nil {
		return PolicyEntry{}, err
	}
	e.CreatedAt = fromMicros(at)
	return e, nil
}

// EntryChanges returns the count of changes of the deny and allow entries as this store last saw it: at Open, and
// after every commit of WriteAgreed that added or removed an entry. It reads nothing, so the core asks it on every
// package request and reads the entries only when the count moved.
func (s *Store) EntryChanges() int64 { return s.entryChanges.Load() }

// noteEntryChanges keeps n when it is newer than the count the store holds. Writes of this process take turns, but
// a commit and the note after it are two steps, so an older count never replaces a newer one.
func (s *Store) noteEntryChanges(n int64) {
	for {
		old := s.entryChanges.Load()
		if n <= old || s.entryChanges.CompareAndSwap(old, n) {
			return
		}
	}
}

// loadEntryChanges reads the count of entry changes of the database, at Open.
func (s *Store) loadEntryChanges(ctx context.Context) error {
	var n int64
	if err := s.db.QueryRowContext(ctx, "SELECT n FROM policy_entry_changes").Scan(&n); err != nil {
		return fmt.Errorf("database file %s: read the count of entry changes: %w", s.name, err)
	}
	s.noteEntryChanges(n)
	return nil
}
