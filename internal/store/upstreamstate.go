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
	err := s.execWrite(ctx, "INSERT INTO sumdb_cache (file, data) VALUES (?, ?) ON CONFLICT (file) DO NOTHING",
		file, data)
	if err != nil {
		return fmt.Errorf("store a checksum database answer: %w", err)
	}
	return nil
}

// MaxIndexPaths bounds the index paths kept for one package type, mirror, and upstream; the oldest go first. A
// mirror of Debian with three suites, four components, and two architectures has 24 Packages indexes.
const MaxIndexPaths = 64

// IndexScope names the index paths of one package type, mirror, and upstream URL.
type IndexScope struct {
	Type, Mirror, Upstream string
}

// RecordIndexPath stores path as the latest index that a client of the scope fetched in the folder dir, and drops
// the oldest paths of the scope beyond MaxIndexPaths. It is node state (decision 0084).
func (s *Store) RecordIndexPath(ctx context.Context, sc IndexScope, dir, path string) error {
	return s.inTx(ctx, "an index path", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO distro_index_paths (type, mirror, upstream, dir, path, seq)
			VALUES (?, ?, ?, ?, ?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM distro_index_paths))
			ON CONFLICT (type, mirror, upstream, dir) DO UPDATE SET path = excluded.path, seq = excluded.seq`,
			sc.Type, sc.Mirror, sc.Upstream, dir, path)
		if err != nil {
			return fmt.Errorf("store an index path: %w", err)
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM distro_index_paths WHERE type = ? AND mirror = ? AND upstream = ?
			AND seq NOT IN (SELECT seq FROM distro_index_paths WHERE type = ? AND mirror = ? AND upstream = ?
			ORDER BY seq DESC LIMIT ?)`, sc.Type, sc.Mirror, sc.Upstream, sc.Type, sc.Mirror, sc.Upstream, MaxIndexPaths)
		if err != nil {
			return fmt.Errorf("drop old index paths: %w", err)
		}
		return nil
	})
}

// IndexPaths returns the index paths of the scope, newest first.
func (s *Store) IndexPaths(ctx context.Context, sc IndexScope) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT path FROM distro_index_paths WHERE type = ? AND mirror = ? AND
		upstream = ? ORDER BY seq DESC LIMIT ?`, sc.Type, sc.Mirror, sc.Upstream, MaxIndexPaths)
	if err != nil {
		return nil, fmt.Errorf("read the index paths: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("read the index paths: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the index paths: %w", err)
	}
	return out, nil
}
