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
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	if _, err := s.db.writable.Exec("CREATE TABLE t (w INTEGER, i INTEGER)"); err != nil {
		t.Fatal(err)
	}
	const workers, rounds = 8, 10
	var wg sync.WaitGroup
	errs := make(chan error, workers*rounds)
	for w := range workers {
		wg.Go(func() {
			for i := range rounds {
				errs <- readThenWrite(s.db.writable, w, i)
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
	if err := s.db.writable.QueryRow("SELECT count(*) FROM t").Scan(&n); err != nil {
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
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	if got := s.db.Stats().MaxOpenConnections; got != maxConns {
		t.Errorf("the pool allows %d connections, want %d", got, maxConns)
	}
}

// TestParallelWritesTakeTurns writes from several goroutines through the write paths of the store, a transaction and
// a single statement, with the busy handler of SQLite turned off on every connection of the pool. A write that met
// the lock of another write of this process would fail at once with SQLITE_BUSY instead of waiting. SQLite queues no
// waiting connection: its busy handler sleeps up to 100 ms between tries, and under a stream of writes a waiting one
// can lose every try until its busy timeout runs out (issue #196). So the writes of one process must take their turn
// before they reach SQLite.
func TestParallelWritesTakeTurns(t *testing.T) {
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	if _, err := s.db.writable.Exec("CREATE TABLE t (w INTEGER, i INTEGER)"); err != nil {
		t.Fatal(err)
	}
	noBusyWait(t, s.db.writable)
	// An even number of rows: half of them go to each table.
	const writers, rows = 8, 26
	var wg sync.WaitGroup
	errs := make(chan error, writers*rows)
	for w := range writers {
		wg.Go(func() {
			for i := range rows {
				errs <- parallelWrite(s, w, i)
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
	for table, want := range map[string]int{"t": writers * rows / 2, "sumdb_cache": writers * rows / 2} {
		var n int
		if err := s.db.writable.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Errorf("table %s has %d rows, want %d", table, n, want)
		}
	}
}

// parallelWrite writes row i of writer w: the even rows in a transaction, the odd ones as a single statement.
func parallelWrite(s *Store, w, i int) error {
	ctx := context.Background()
	if i%2 == 1 {
		return s.PutSumDBCache(ctx, fmt.Sprintf("lookup/w%d-%d", w, i), []byte("answer"))
	}
	return s.inTx(ctx, "a test row", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO t (w, i) VALUES (?, ?)", w, i)
		return err
	})
}

// noBusyWait turns off the busy handler on every connection of the pool, so a statement that meets a lock fails at
// once: a busy timeout of 0 or less turns off all busy handlers (https://www.sqlite.org/c3ref/busy_timeout.html,
// https://www.sqlite.org/pragma.html#pragma_busy_timeout). It holds all connections at the same time, so that each
// one gets the setting; the pool keeps them open afterward.
func noBusyWait(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := context.Background()
	conns := make([]*sql.Conn, 0, maxConns)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for range maxConns {
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		if _, err := c.ExecContext(ctx, "PRAGMA busy_timeout = 0"); err != nil {
			t.Fatal(err)
		}
	}
}
