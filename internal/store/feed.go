// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// FeedSource is the state of one directory of the OSV export after the last update that stored every MAL record
// of its list. It is node state.
type FeedSource struct {
	// Ecosystem is the directory, such as npm or PyPI.
	Ecosystem string
	// ReadAt is the start of that update.
	ReadAt time.Time
	// ListModified is the Last-Modified header of the list, or empty.
	ListModified string
}

// FeedRecord is one MAL record of one directory, with the packages it names in that directory.
type FeedRecord struct {
	Ecosystem string
	ID        string
	// Modified is the time of the record. The store keeps it with nanoseconds.
	Modified time.Time
	// Withdrawn is the withdrawn time of the record, or the zero time.
	Withdrawn time.Time
	Entries   []FeedEntry
}

// FeedEntry is one package of a record.
type FeedEntry struct {
	// Type is the package type, Name the name in the form the type compares, or "*" for every package.
	Type string
	Name string
	// Data holds the versions and ranges in the encoding of the feed. The store does not read it.
	Data []byte
}

// FeedMatch is an entry that FeedEntries found, with the record it belongs to.
type FeedMatch struct {
	ID        string
	Withdrawn time.Time
	Data      []byte
}

// FeedSource returns the state of the directory ecosystem, or an error that wraps ErrNotFound before its first
// complete update.
func (s *Store) FeedSource(ctx context.Context, ecosystem string) (FeedSource, error) {
	src := FeedSource{Ecosystem: ecosystem}
	var readAt int64
	err := s.db.QueryRowContext(ctx, "SELECT read_at, list_modified FROM feed_sources WHERE ecosystem = ?",
		ecosystem).Scan(&readAt, &src.ListModified)
	if errors.Is(err, sql.ErrNoRows) {
		return FeedSource{}, fmt.Errorf("feed source %s: %w", ecosystem, ErrNotFound)
	}
	if err != nil {
		return FeedSource{}, fmt.Errorf("read the feed source %s: %w", ecosystem, err)
	}
	src.ReadAt = fromMicros(readAt)
	return src, nil
}

// PutFeedSource stores the state of a directory after an update that stored every record of its list.
func (s *Store) PutFeedSource(ctx context.Context, src FeedSource) error {
	if err := checkTime("the read time of the feed", src.ReadAt); err != nil {
		return err
	}
	err := s.execWrite(ctx, `INSERT INTO feed_sources (ecosystem, read_at, list_modified) VALUES (?, ?, ?)
		ON CONFLICT (ecosystem) DO UPDATE SET read_at = excluded.read_at, list_modified = excluded.list_modified`,
		src.Ecosystem, micros(src.ReadAt), src.ListModified)
	if err != nil {
		return fmt.Errorf("store the feed source %s: %w", src.Ecosystem, err)
	}
	return nil
}

// FeedRecordTimes returns the modified time of every stored record of the directory ecosystem, by id.
func (s *Store) FeedRecordTimes(ctx context.Context, ecosystem string) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, modified FROM feed_records WHERE ecosystem = ?", ecosystem)
	if err != nil {
		return nil, fmt.Errorf("read the feed records of %s: %w", ecosystem, err)
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id, modified string
		if err := rows.Scan(&id, &modified); err != nil {
			return nil, fmt.Errorf("read the feed records of %s: %w", ecosystem, err)
		}
		t, err := time.Parse(time.RFC3339Nano, modified)
		if err != nil {
			return nil, fmt.Errorf("feed record %s of %s has the time %q: %w", id, ecosystem, modified, err)
		}
		out[id] = t
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the feed records of %s: %w", ecosystem, err)
	}
	return out, nil
}

// PutFeedRecords stores recs in one transaction. Each record replaces the stored record of its directory and id,
// with all its entries.
func (s *Store) PutFeedRecords(ctx context.Context, recs []FeedRecord) error {
	return s.inTx(ctx, "the feed records", func(tx *sql.Tx) error {
		for _, r := range recs {
			if err := putFeedRecord(ctx, tx, r); err != nil {
				return err
			}
		}
		return nil
	})
}

func putFeedRecord(ctx context.Context, tx *sql.Tx, r FeedRecord) error {
	if r.Modified.IsZero() {
		return fmt.Errorf("feed record %s of %s: the modified time is missing", r.ID, r.Ecosystem)
	}
	if err := errors.Join(checkTime("the modified time", r.Modified), checkTime("the withdrawn time", r.Withdrawn)); err != nil {
		return fmt.Errorf("feed record %s of %s: %w", r.ID, r.Ecosystem, err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM feed_records WHERE ecosystem = ? AND id = ?",
		r.Ecosystem, r.ID); err != nil {
		return fmt.Errorf("replace the feed record %s of %s: %w", r.ID, r.Ecosystem, err)
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO feed_records (ecosystem, id, modified) VALUES (?, ?, ?)",
		r.Ecosystem, r.ID, r.Modified.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("store the feed record %s of %s: %w", r.ID, r.Ecosystem, err)
	}
	var withdrawn sql.NullInt64
	if !r.Withdrawn.IsZero() {
		withdrawn = sql.NullInt64{Int64: micros(r.Withdrawn), Valid: true}
	}
	for _, e := range r.Entries {
		_, err := tx.ExecContext(ctx, `INSERT INTO feed_entries (ecosystem, id, type, name, withdrawn, data)
			VALUES (?, ?, ?, ?, ?, ?)`, r.Ecosystem, r.ID, e.Type, e.Name, withdrawn, string(e.Data))
		if err != nil {
			return fmt.Errorf("store an entry of the feed record %s of %s: %w", r.ID, r.Ecosystem, err)
		}
	}
	return nil
}

// DeleteFeedRecords removes the records ids of the directory ecosystem, with their entries, in the transaction of
// a, so the removal and the audit log entry that lists it commit together. The feed tables are node state; the
// transaction of WriteAgreed is the one that carries an audit log entry with a change.
func (a *Agreed) DeleteFeedRecords(ctx context.Context, ecosystem string, ids []string) error {
	for _, id := range ids {
		if _, err := a.tx.ExecContext(ctx, "DELETE FROM feed_records WHERE ecosystem = ? AND id = ?",
			ecosystem, id); err != nil {
			return fmt.Errorf("remove the feed record %s of %s: %w", id, ecosystem, err)
		}
	}
	return nil
}

// HasUnreadableFeedRecord reports whether the directory ecosystem holds a record that did not parse, in the
// transaction of a. The feed marks the data of each entry of such a record with "unreadable": true
// (internal/feed, storedEntry).
func (a *Agreed) HasUnreadableFeedRecord(ctx context.Context, ecosystem string) (bool, error) {
	var found bool
	err := a.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM feed_entries WHERE ecosystem = ?
		AND json_valid(data) AND json_extract(data, '$.unreadable') = 1)`, ecosystem).Scan(&found)
	if err != nil {
		return false, fmt.Errorf("read the unreadable feed records of %s: %w", ecosystem, err)
	}
	return found, nil
}

// FeedEntries returns the entries of the package type typ whose name is one of names, from every directory.
func (s *Store) FeedEntries(ctx context.Context, typ string, names ...string) ([]FeedMatch, error) {
	if len(names) == 0 {
		return nil, nil
	}
	args := []any{typ}
	for _, n := range names {
		args = append(args, n)
	}
	marks := strings.TrimSuffix(strings.Repeat("?, ", len(names)), ", ")
	rows, err := s.db.QueryContext(ctx, "SELECT id, withdrawn, data FROM feed_entries WHERE type = ? AND name IN ("+
		marks+") ORDER BY id", args...)
	if err != nil {
		return nil, fmt.Errorf("read the feed entries of %s: %w", typ, err)
	}
	defer rows.Close()
	var out []FeedMatch
	for rows.Next() {
		m, err := scanFeedMatch(rows)
		if err != nil {
			return nil, fmt.Errorf("read the feed entries of %s: %w", typ, err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the feed entries of %s: %w", typ, err)
	}
	return out, nil
}

// scanner is what *sql.Rows and *sql.Row have in common.
type scanner interface {
	Scan(dest ...any) error
}

func scanFeedMatch(row scanner, extra ...any) (FeedMatch, error) {
	var m FeedMatch
	var withdrawn sql.NullInt64
	var data string
	if err := row.Scan(append([]any{&m.ID, &withdrawn, &data}, extra...)...); err != nil {
		return FeedMatch{}, err
	}
	if withdrawn.Valid {
		m.Withdrawn = fromMicros(withdrawn.Int64)
	}
	m.Data = []byte(data)
	return m, nil
}
