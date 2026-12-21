// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// MaxAuditPage is the most entries that one read of the audit log returns. A read holds a shared lock, which keeps
// every write waiting in the rollback journal mode of the database (see dsn), so a long read reads in pages.
const MaxAuditPage = 1000

// AuditFilter selects entries of the audit log. A zero field selects every entry. The text fields are compared
// byte for byte.
type AuditFilter struct {
	// From is the first time, To the time after the last: From <= time < To.
	From, To time.Time
	Kind     string
	// Kinds selects the entries of any of these kinds, as well as Kind; empty selects every kind.
	Kinds   []string
	Code    string
	Mirror  string
	Package string
	Version string
	Actor   string
	// UserAndTokens selects the entries of the user with this id and of every personal token of the user, as well as
	// Actor; 0 selects every actor. The tokens come from the table tokens in the same statement, so a user with many
	// tokens needs no list of arguments.
	UserAndTokens int64
	Address       string
}

// MaxAuditList is the most values of Kinds, far below the limit of SQLite on the arguments of a statement.
const MaxAuditList = 1000

// AuditPage is one page of a read by id. A zero field does not limit the read.
type AuditPage struct {
	// After and Before select the entries with an id above After and below Before. UpTo selects the ids up to and
	// including it, so that a read in pages ends at the entries that existed when it started.
	After, Before, UpTo int64
	// Oldest reads the oldest entries first; by default the newest come first.
	Oldest bool
	// Limit is 1 to MaxAuditPage.
	Limit int
}

const auditColumns = `id, node, seq, at, kind, actor, port, address, mirror, package, version, file, code,
	would_block, reason, details, prev_sha256, sha256`

// where returns the condition of f and p and its arguments. The column names are constants; every value is an
// argument.
func (f AuditFilter) where(p AuditPage) (string, []any) {
	var conds []string
	var args []any
	add := func(cond string, v any) {
		conds = append(conds, cond)
		args = append(args, v)
	}
	if !f.From.IsZero() {
		add("at >= ?", micros(f.From))
	}
	if !f.To.IsZero() {
		add("at < ?", micros(f.To))
	}
	for _, c := range []struct{ col, v string }{{"kind", f.Kind}, {"code", f.Code}, {"mirror", f.Mirror},
		{"package", f.Package}, {"version", f.Version}, {"actor", f.Actor}, {"address", f.Address}} {
		if c.v != "" {
			add(c.col+" = ?", c.v)
		}
	}
	if len(f.Kinds) > 0 {
		conds = append(conds, "kind IN (?"+strings.Repeat(", ?", len(f.Kinds)-1)+")")
		for _, k := range f.Kinds {
			args = append(args, k)
		}
	}
	if f.UserAndTokens > 0 {
		conds = append(conds, "(actor = ? OR actor IN (SELECT 'token:' || id FROM tokens WHERE owner_id = ?))")
		args = append(args, "user:"+strconv.FormatInt(f.UserAndTokens, 10), f.UserAndTokens)
	}
	for _, c := range []struct {
		cond string
		v    int64
	}{{"id > ?", p.After}, {"id < ?", p.Before}, {"id <= ?", p.UpTo}} {
		if c.v > 0 {
			add(c.cond, c.v)
		}
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func (f AuditFilter) check() error {
	if !f.From.IsZero() && !f.To.IsZero() && f.From.After(f.To) {
		return errors.New("the start of the time range is after its end")
	}
	if len(f.Kinds) > MaxAuditList {
		return fmt.Errorf("a filter has more than %d kinds", MaxAuditList)
	}
	if f.UserAndTokens < 0 {
		return fmt.Errorf("a filter names user %d; an id starts at 1", f.UserAndTokens)
	}
	for _, t := range []time.Time{f.From, f.To} {
		if !t.IsZero() {
			if err := checkTime("a time of the filter", t); err != nil {
				return err
			}
		}
	}
	return nil
}

// AuditEntries returns one page of the entries that f selects, the newest first unless p.Oldest is set.
func (s *Store) AuditEntries(ctx context.Context, f AuditFilter, p AuditPage) ([]AuditEntry, error) {
	if p.Limit < 1 || p.Limit > MaxAuditPage {
		return nil, fmt.Errorf("read the audit log: a page has 1 to %d entries, not %d", MaxAuditPage, p.Limit)
	}
	if err := f.check(); err != nil {
		return nil, fmt.Errorf("read the audit log: %w", err)
	}
	where, args := f.where(p)
	order := " ORDER BY id DESC"
	if p.Oldest {
		order = " ORDER BY id"
	}
	return s.auditRows(ctx, "SELECT "+auditColumns+" FROM audit_log"+where+order+" LIMIT ?", append(args, p.Limit)...)
}

// MaxAuditLatest is the most entries that one read of LatestAuditEntries returns.
const MaxAuditLatest = 100_000

// LatestAuditEntries returns the newest entry that f selects of each mirror, package, and version, the newest first,
// at most limit of them. The database groups the entries, so the repeats of a version are never read out.
func (s *Store) LatestAuditEntries(ctx context.Context, f AuditFilter, limit int) ([]AuditEntry, error) {
	if limit < 1 || limit > MaxAuditLatest {
		return nil, fmt.Errorf("read the audit log: a read has 1 to %d entries, not %d", MaxAuditLatest, limit)
	}
	if err := f.check(); err != nil {
		return nil, fmt.Errorf("read the audit log: %w", err)
	}
	where, args := f.where(AuditPage{})
	return s.auditRows(ctx, "SELECT "+auditColumns+" FROM audit_log WHERE id IN (SELECT max(id) FROM audit_log"+
		where+" GROUP BY mirror, package, version ORDER BY max(id) DESC LIMIT ?) ORDER BY id DESC",
		append(args, limit)...)
}

// CountAudit counts the entries that f selects with an id up to upTo, and stops counting at most: a count costs as
// much as a read.
func (s *Store) CountAudit(ctx context.Context, f AuditFilter, upTo int64, most int) (int, error) {
	if err := f.check(); err != nil {
		return 0, fmt.Errorf("count the audit log: %w", err)
	}
	where, args := f.where(AuditPage{UpTo: upTo})
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM audit_log"+where+" LIMIT ?)",
		append(args, most)...).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count the audit log: %w", err)
	}
	return n, nil
}

// AuditEntryAt returns the entry with seq on node, or an error that wraps ErrNotFound. node and seq are unique
// together (migration 0002), so a node and a number name one entry on every node.
func (s *Store) AuditEntryAt(ctx context.Context, node string, seq int64) (AuditEntry, error) {
	rows, err := s.auditRows(ctx, "SELECT "+auditColumns+" FROM audit_log WHERE node = ? AND seq = ?", node, seq)
	if err != nil {
		return AuditEntry{}, err
	}
	if len(rows) == 0 {
		return AuditEntry{}, fmt.Errorf("audit entry %d of node %s: %w", seq, node, ErrNotFound)
	}
	return rows[0], nil
}

// LastAuditID returns the id of the newest entry, or 0 for an empty audit log.
func (s *Store) LastAuditID(ctx context.Context) (int64, error) {
	var id int64
	if err := s.db.QueryRowContext(ctx, "SELECT ifnull(max(id), 0) FROM audit_log").Scan(&id); err != nil {
		return 0, fmt.Errorf("read the audit log: %w", err)
	}
	return id, nil
}

func (s *Store) auditRows(ctx context.Context, query string, args ...any) ([]AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("read the audit log: %w", err)
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, fmt.Errorf("read the audit log: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the audit log: %w", err)
	}
	return out, nil
}

func scanAudit(row interface{ Scan(...any) error }) (AuditEntry, error) {
	var e AuditEntry
	var at int64
	var details string
	var prev, sum []byte
	if err := row.Scan(&e.ID, &e.Node, &e.Seq, &at, &e.Kind, &e.Actor, &e.Port, &e.Address, &e.Mirror, &e.Package,
		&e.Version, &e.File, &e.Code, &e.WouldBlock, &e.Reason, &details, &prev, &sum); err != nil {
		return AuditEntry{}, err
	}
	// The schema allows only 32 bytes; a shorter value would leave the rest zero and fail the check of the chain.
	if len(prev) != len(e.Prev) || len(sum) != len(e.Sum) {
		return AuditEntry{}, fmt.Errorf("entry %d has a hash that is not 32 bytes", e.ID)
	}
	copy(e.Prev[:], prev)
	copy(e.Sum[:], sum)
	e.Time = fromMicros(at)
	e.Details = []byte(details)
	return e, nil
}
