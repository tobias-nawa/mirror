// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

// TestReadThenWriteTransactions runs transactions that read and then write from several goroutines. With a deferred
// BEGIN, two of them can hold the shared lock and both ask for the write lock; SQLite then fails one with
// SQLITE_BUSY at once instead of waiting for the busy timeout
// (https://www.sqlite.org/lang_transaction.html#deferred_immediate_and_exclusive_transactions).
func TestReadThenWriteTransactions(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	if _, err := s.db.Exec("CREATE TABLE t (w INTEGER, i INTEGER)"); err != nil {
		t.Fatal(err)
	}
	const workers, rounds = 8, 10
	var wg sync.WaitGroup
	errs := make(chan error, workers*rounds)
	for w := range workers {
		wg.Go(func() {
			for i := range rounds {
				errs <- readThenWrite(s.db, w, i)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM t").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != workers*rounds {
		t.Errorf("%d rows, want %d", n, workers*rounds)
	}
}

func readThenWrite(db *sql.DB, w, i int) error {
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM t").Scan(&n); err != nil {
		return fmt.Errorf("select: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO t (w, i) VALUES (?, ?)", w, i); err != nil {
		return fmt.Errorf("insert: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func TestPoolIsBounded(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	if got := s.db.Stats().MaxOpenConnections; got != maxConns {
		t.Errorf("the pool allows %d connections, want %d", got, maxConns)
	}
}
