// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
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

// UpdateCheck is the state of the daily check for a new release of mirror (docs/concepts/15-updates.md, The daily
// check). It is node state, one row.
type UpdateCheck struct {
	// Sequence and Revoked are the state of the release checks: the highest sequence number seen and the revoked
	// release keys.
	Sequence uint64
	Revoked  []string
	// CheckedAt is the time of the last check, Outcome its result: newest, available, cooldown, failed, or
	// refused. Reason says why it failed or refused; Freshness why the newest release is unknown.
	CheckedAt time.Time
	Outcome   string
	Reason    string
	Freshness string
	// GoodAt is the time of the last check that accepted a manifest, zero before the first; Version, Published,
	// and Offered are that release, its release date, and the end of its cooldown.
	GoodAt    time.Time
	Version   string
	Published time.Time
	Offered   time.Time
}

// UpdateCheck returns the state of the daily check, or an error that wraps ErrNotFound before the first check.
func (s *Store) UpdateCheck(ctx context.Context) (UpdateCheck, error) {
	var u UpdateCheck
	var seq, checked int64
	var revoked string
	var good, published, offered sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT sequence, revoked, checked_at, outcome, reason, freshness, good_at,
		version, published, offered FROM update_check WHERE id = 1`).Scan(&seq, &revoked, &checked, &u.Outcome,
		&u.Reason, &u.Freshness, &good, &u.Version, &published, &offered)
	if errors.Is(err, sql.ErrNoRows) {
		return UpdateCheck{}, fmt.Errorf("the update check: %w", ErrNotFound)
	}
	if err != nil {
		return UpdateCheck{}, fmt.Errorf("read the update check: %w", err)
	}
	if err := json.Unmarshal([]byte(revoked), &u.Revoked); err != nil {
		return UpdateCheck{}, fmt.Errorf("read the update check: the revoked keys: %w", err)
	}
	u.Sequence, u.CheckedAt = uint64(seq), fromMicros(checked)
	u.GoodAt, u.Published, u.Offered = nullTime(good), nullTime(published), nullTime(offered)
	return u, nil
}

// PutUpdateCheck stores the state of the daily check in place of the stored one.
func (s *Store) PutUpdateCheck(ctx context.Context, u UpdateCheck) error {
	if u.Sequence > 1<<63-1 {
		return errors.New("store the update check: the sequence number is out of range")
	}
	if err := checkTime("the time of the update check", u.CheckedAt); err != nil {
		return err
	}
	revoked, err := json.Marshal(append([]string{}, u.Revoked...))
	if err != nil {
		return fmt.Errorf("store the update check: %w", err)
	}
	err = s.execWrite(ctx, `INSERT OR REPLACE INTO update_check (id, sequence, revoked, checked_at, outcome, reason,
		freshness, good_at, version, published, offered) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		int64(u.Sequence), string(revoked), micros(u.CheckedAt), u.Outcome, u.Reason, u.Freshness,
		nullMicros(u.GoodAt), u.Version, nullMicros(u.Published), nullMicros(u.Offered))
	if err != nil {
		return fmt.Errorf("store the update check: %w", err)
	}
	return nil
}

// nullMicros stores the zero time as NULL.
func nullMicros(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return micros(t)
}

func nullTime(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return fromMicros(v.Int64)
}
