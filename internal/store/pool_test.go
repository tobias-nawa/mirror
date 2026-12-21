// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"modernc.org/sqlite"
)

// sqliteBusy is the result code of SQLite for a lock that another connection holds
// (https://www.sqlite.org/rescode.html#busy).
const sqliteBusy = 5

// TestReadThenWriteTransactions proves that a transaction of the pool takes the write lock at its begin. With a
// deferred BEGIN, two transactions that read and then write can both hold the shared lock; the one that asks second
// for the write lock then fails at once with SQLITE_BUSY instead of waiting for the busy timeout
// (https://www.sqlite.org/lang_transaction.html#deferred_immediate_and_exclusive_transactions). With BEGIN IMMEDIATE
// the first transaction holds the write lock after its read, so a second one cannot hold a read next to it: its
// begin waits until the first ends. Each step waits for the one before it, never for a time, so the test does not
// depend on the speed of the disk.
func TestReadThenWriteTransactions(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	db := s.db.writable
	if _, err := db.Exec("CREATE TABLE t (i INTEGER)"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	first, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback() }()
	if n, err := countRows(ctx, first); err != nil || n != 0 {
		t.Fatalf("the first transaction read %d rows (error %v), want 0", n, err)
	}
	if err := tryWriteLock(ctx, db); !isBusy(err) {
		t.Fatalf("another connection got the write lock while the first transaction was open (error %v), "+
			"want SQLITE_BUSY: the pool begins transactions deferred", err)
	}
	second := make(chan readWrite, 1)
	go func() { second <- readThenWrite(ctx, db, 2) }()
	if _, err := first.ExecContext(ctx, "INSERT INTO t (i) VALUES (1)"); err != nil {
		t.Fatalf("insert of the first transaction: %v", err)
	}
	if err := first.Commit(); err != nil {
		t.Fatalf("commit of the first transaction: %v", err)
	}
	got := <-second
	if got.err != nil {
		t.Fatalf("the second transaction did not wait for the first: %v", got.err)
	}
	if got.read != 1 {
		t.Errorf("the second transaction read %d rows, want 1: it read before the first one ended", got.read)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM t").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("%d rows, want 2", n)
	}
}

// readWrite is the result of readThenWrite, with the number of rows that the transaction read before it wrote.
type readWrite struct {
	read int
	err  error
}

func readThenWrite(ctx context.Context, db *sql.DB, i int) readWrite {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return readWrite{err: fmt.Errorf("begin: %w", err)}
	}
	defer func() { _ = tx.Rollback() }()
	n, err := countRows(ctx, tx)
	if err != nil {
		return readWrite{err: fmt.Errorf("select: %w", err)}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO t (i) VALUES (?)", i); err != nil {
		return readWrite{read: n, err: fmt.Errorf("insert: %w", err)}
	}
	if err := tx.Commit(); err != nil {
		return readWrite{read: n, err: fmt.Errorf("commit: %w", err)}
	}
	return readWrite{read: n}
}

func countRows(ctx context.Context, tx *sql.Tx) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, "SELECT count(*) FROM t").Scan(&n)
	return n, err
}

// tryWriteLock asks for the write lock on a connection of its own with the busy handler turned off, so that it fails
// at once instead of waiting (https://www.sqlite.org/c3ref/busy_timeout.html). It gives a lock it got back at once,
// and it sets the busy timeout of the connection back before the pool takes the connection again.
func tryWriteLock(ctx context.Context, db *sql.DB) (err error) {
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, c.Close()) }()
	if _, err := c.ExecContext(ctx, "PRAGMA busy_timeout = 0"); err != nil {
		return err
	}
	defer func() {
		_, e := c.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout = %d", busyTimeout.Milliseconds()))
		err = errors.Join(err, e)
	}()
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	_, err = c.ExecContext(ctx, "ROLLBACK")
	return err
}

func isBusy(err error) bool {
	var e *sqlite.Error
	return errors.As(err, &e) && e.Code()&0xff == sqliteBusy
}

func TestPoolIsBounded(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
