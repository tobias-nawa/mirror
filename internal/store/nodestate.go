// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Node state that a package of the node writes without a command (docs/concepts/06-architecture.md): the state of
// the reader of the Go checksum database, and the progress of the scrub.

package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrConflict means the stored value is not the one the caller expected: another caller changed it first.
var ErrConflict = errors.New("the stored value changed")

// SumDBLatest returns the latest tree head of the checksum database name that mirror verified, or an error that
// wraps ErrNotFound before the first one. It is node state.
func (s *Store) SumDBLatest(ctx context.Context, name string) ([]byte, error) {
	var data []byte
	err := s.db.QueryRowContext(ctx, "SELECT note FROM sumdb_latest WHERE name = ?", name).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("tree head of %s: %w", name, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("read the tree head of %s: %w", name, err)
	}
	return data, nil
}

// SwapSumDBLatest stores the tree head next with the tree size size in place of old, in one transaction. old is
// empty when no tree head is stored. When the stored tree head is not old, it changes nothing and returns an error
// that wraps ErrConflict. A tree head that is not larger than the stored one is refused by the schema.
func (s *Store) SwapSumDBLatest(ctx context.Context, name string, old, next []byte, size int64) error {
	return s.inTx(ctx, "the tree head of "+name, func(tx *sql.Tx) error {
		var stored []byte
		err := tx.QueryRowContext(ctx, "SELECT note FROM sumdb_latest WHERE name = ?", name).Scan(&stored)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if len(old) != 0 {
				return fmt.Errorf("tree head of %s: %w", name, ErrConflict)
			}
			_, err = tx.ExecContext(ctx, "INSERT INTO sumdb_latest (name, size, note) VALUES (?, ?, ?)",
				name, size, next)
		case err != nil:
			return fmt.Errorf("read the tree head of %s: %w", name, err)
		case !bytes.Equal(stored, old):
			return fmt.Errorf("tree head of %s: %w", name, ErrConflict)
		default:
			_, err = tx.ExecContext(ctx, "UPDATE sumdb_latest SET size = ?, note = ? WHERE name = ?", size, next, name)
		}
		if err != nil {
			return fmt.Errorf("store the tree head of %s: %w", name, err)
		}
		return nil
	})
}

// SumDBCache returns a verified answer of the checksum database by its cache file name, or an error that wraps
// ErrNotFound.
func (s *Store) SumDBCache(ctx context.Context, file string) ([]byte, error) {
	var data []byte
	err := s.db.QueryRowContext(ctx, "SELECT data FROM sumdb_cache WHERE file = ?", file).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("checksum database answer: %w", ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("read a checksum database answer: %w", err)
	}
	return data, nil
}

// PutSumDBCache stores a verified answer of the checksum database. An answer that is stored already stays: an
// answer under one name never changes.
func (s *Store) PutSumDBCache(ctx context.Context, file string, data []byte) error {
	err := s.execWrite(ctx, "INSERT INTO sumdb_cache (file, data) VALUES (?, ?) ON CONFLICT (file) DO NOTHING",
		file, data)
	if err != nil {
		return fmt.Errorf("store a checksum database answer: %w", err)
	}
	return nil
}

// ScrubProgress is the progress of the scrub of this node (node state). The zero value means that no pass ever
// started.
type ScrubProgress struct {
	// PassStartedAt is the start of the pass that runs; zero when none runs.
	PassStartedAt time.Time
	// Area is "blobs" or "quarantine" while a pass runs, and After the sha256 in hex of the last file the pass read
	// there, empty at the start of the area.
	Area  string
	After string
	// Percent is the share of the running pass that is done, 0 to 100.
	Percent int
	// LastStartedAt and LastFinishedAt are the start and the end of the last pass that finished; zero before the
	// first one.
	LastStartedAt  time.Time
	LastFinishedAt time.Time
}

func (p ScrubProgress) check() error {
	running := !p.PassStartedAt.IsZero()
	switch {
	case running != (p.Area == "blobs" || p.Area == "quarantine"):
		return fmt.Errorf("scrub progress: area %q does not fit a pass that runs: %t", p.Area, running)
	case p.After != "" && !isHexSum(p.After):
		return errors.New("scrub progress: the last file is not a sha256 in lowercase hex")
	case p.Percent < 0 || p.Percent > 100:
		return fmt.Errorf("scrub progress: %d percent", p.Percent)
	case p.LastStartedAt.IsZero() != p.LastFinishedAt.IsZero():
		return errors.New("scrub progress: the last pass needs both its start and its end")
	}
	for _, t := range []time.Time{p.PassStartedAt, p.LastStartedAt, p.LastFinishedAt} {
		if err := checkTime("a time of the scrub progress", t); !t.IsZero() && err != nil {
			return err
		}
	}
	return nil
}

func isHexSum(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ScrubProgress returns the progress of the scrub; the zero value when no pass ever started.
func (s *Store) ScrubProgress(ctx context.Context) (ScrubProgress, error) {
	var started, last, finished sql.NullInt64
	var area, after sql.NullString
	var p ScrubProgress
	err := s.db.QueryRowContext(ctx, `SELECT pass_started_at, area, after_sha256, percent, last_started_at,
		last_finished_at FROM scrub_progress WHERE id = 1`).Scan(&started, &area, &after, &p.Percent, &last, &finished)
	if errors.Is(err, sql.ErrNoRows) {
		return ScrubProgress{}, nil
	}
	if err != nil {
		return ScrubProgress{}, fmt.Errorf("read the scrub progress: %w", err)
	}
	p.Area, p.After = area.String, after.String
	p.PassStartedAt, p.LastStartedAt, p.LastFinishedAt = nullTime(started), nullTime(last), nullTime(finished)
	return p, nil
}

// PutScrubProgress replaces the progress of the scrub.
func (s *Store) PutScrubProgress(ctx context.Context, p ScrubProgress) error {
	if err := p.check(); err != nil {
		return err
	}
	err := s.execWrite(ctx, `INSERT INTO scrub_progress (id, pass_started_at, area, after_sha256, percent,
		last_started_at, last_finished_at) VALUES (1, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET pass_started_at = excluded.pass_started_at, area = excluded.area,
		after_sha256 = excluded.after_sha256, percent = excluded.percent, last_started_at = excluded.last_started_at,
		last_finished_at = excluded.last_finished_at`,
		nullMicros(p.PassStartedAt), nullString(p.Area), nullString(p.After), p.Percent, nullMicros(p.LastStartedAt),
		nullMicros(p.LastFinishedAt))
	if err != nil {
		return fmt.Errorf("store the scrub progress: %w", err)
	}
	return nil
}

func nullTime(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return fromMicros(v.Int64)
}

func nullMicros(t time.Time) sql.NullInt64 {
	if t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: micros(t), Valid: true}
}
