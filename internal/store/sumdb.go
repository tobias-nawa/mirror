// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	_, err := s.db.ExecContext(ctx, "INSERT INTO sumdb_cache (file, data) VALUES (?, ?) ON CONFLICT (file) DO NOTHING",
		file, data)
	if err != nil {
		return fmt.Errorf("store a checksum database answer: %w", err)
	}
	return nil
}
