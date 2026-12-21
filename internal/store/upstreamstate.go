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

// IndexScope names the index paths of one package type, mirror, and upstream URL.
type IndexScope struct {
	Type, Mirror, Upstream string
}

// IndexPath is the latest index of one folder. Used marks a record made because the index served a package.
type IndexPath struct {
	Dir, Path string
	Used      bool
}

// indexOrder sorts the index paths of a scope from the one kept longest to the one dropped first: the ones that
// served a package, most recently first, then the others, newest first.
const indexOrder = "ORDER BY used_seq > 0 DESC, used_seq DESC, seq DESC"

// RecordIndexPath stores p as the latest index that a client of the scope fetched in its folder, and keeps at most
// max paths of the scope: p and the first others in indexOrder. A record with Used also marks the index as the last
// one that served a package; one without keeps that mark. It is node state (decision 0084).
func (s *Store) RecordIndexPath(ctx context.Context, sc IndexScope, p IndexPath, max int) error {
	if max < 1 {
		return fmt.Errorf("store an index path: a limit of %d paths", max)
	}
	return s.inTx(ctx, "an index path", func(tx *sql.Tx) error {
		next := "(SELECT COALESCE(MAX(seq), 0) + 1 FROM distro_index_paths)"
		used := "0"
		if p.Used {
			used = "(SELECT COALESCE(MAX(used_seq), 0) + 1 FROM distro_index_paths)"
		}
		update := "path = excluded.path, seq = excluded.seq"
		if p.Used {
			update += ", used_seq = excluded.used_seq"
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO distro_index_paths (type, mirror, upstream, dir, path, seq,
			used_seq) VALUES (?, ?, ?, ?, ?, `+next+`, `+used+`)
			ON CONFLICT (type, mirror, upstream, dir) DO UPDATE SET `+update, sc.Type, sc.Mirror, sc.Upstream, p.Dir,
			p.Path)
		if err != nil {
			return fmt.Errorf("store an index path: %w", err)
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM distro_index_paths WHERE type = ? AND mirror = ? AND upstream = ?
			AND dir <> ? AND dir NOT IN (SELECT dir FROM distro_index_paths WHERE type = ? AND mirror = ? AND
			upstream = ? AND dir <> ? `+indexOrder+` LIMIT ?)`, sc.Type, sc.Mirror, sc.Upstream, p.Dir, sc.Type,
			sc.Mirror, sc.Upstream, p.Dir, max-1)
		if err != nil {
			return fmt.Errorf("drop old index paths: %w", err)
		}
		return nil
	})
}

// IndexPaths returns the index paths of the scope in indexOrder, at most max of them.
func (s *Store) IndexPaths(ctx context.Context, sc IndexScope, max int) ([]IndexPath, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT dir, path, used_seq > 0 FROM distro_index_paths WHERE type = ? AND
		mirror = ? AND upstream = ? `+indexOrder+` LIMIT ?`, sc.Type, sc.Mirror, sc.Upstream, max)
	if err != nil {
		return nil, fmt.Errorf("read the index paths: %w", err)
	}
	defer rows.Close()
	var out []IndexPath
	for rows.Next() {
		var p IndexPath
		if err := rows.Scan(&p.Dir, &p.Path, &p.Used); err != nil {
			return nil, fmt.Errorf("read the index paths: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the index paths: %w", err)
	}
	return out, nil
}
