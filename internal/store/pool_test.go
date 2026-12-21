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
	"time"
)

// TestReadThenWriteTransactions proves that a transaction of the pool takes the write lock at its begin. With a
// deferred BEGIN, two transactions that read and then write can both hold the shared lock; the one that asks second
// for the write lock then fails at once with SQLITE_BUSY instead of waiting for the busy timeout
// (https://www.sqlite.org/lang_transaction.html#deferred_immediate_and_exclusive_transactions). With BEGIN IMMEDIATE
// the first transaction holds the write lock after its read, so a second one cannot hold a read next to it: its
// begin waits until the first ends. Each step waits for the one before it, never for a time, so the test does not
// depend on the speed of the disk.
func TestReadThenWriteTransactions(t *testing.T) {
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
// https://www.sqlite.org/pragma.html#pragma_busy_timeout).
func noBusyWait(t *testing.T, db *sql.DB) {
	t.Helper()
	setBusyTimeout(t, db, 0)
}

// setBusyTimeout sets the busy timeout of every connection of the pool to ms milliseconds. It holds all connections
// at the same time, so that each one gets the setting; the pool keeps them open afterward.
func setBusyTimeout(t *testing.T, db *sql.DB, ms int) {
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
		if _, err := c.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout = %d", ms)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestReadsUnderAStreamOfCommits reads while two writers commit large transactions one after the other, with a busy
// timeout of 50 ms, so that most of the time a commit holds the exclusive lock. A read that waited for that lock in
// the busy handler of SQLite would often lose every try between two commits and fail with SQLITE_BUSY, as reads did
// on the Windows runner with the busy timeout of 5 s (issue #303). A read that waits for the commit in Go never
// meets it.
func TestReadsUnderAStreamOfCommits(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.execWrite(ctx, "CREATE TABLE t (b BLOB)"); err != nil {
		t.Fatal(err)
	}
	setBusyTimeout(t, s.db.writable, 50)
	stop := make(chan struct{})
	var writers, readers sync.WaitGroup
	errs := make(chan error, 100)
	for range 2 {
		writers.Go(func() {
			for range 40 {
				errs <- s.inTx(ctx, "a large row", func(tx *sql.Tx) error {
					// A new row of 1 MB goes to new pages at the end of the file, which the journal does not hold: the
					// commit writes them, while the statements only fill the page cache.
					if _, err := tx.ExecContext(ctx, "INSERT INTO t (b) VALUES (zeroblob(1000000))"); err != nil {
						return err
					}
					_, err := tx.ExecContext(ctx, "DELETE FROM t WHERE rowid < (SELECT max(rowid) FROM t)")
					return err
				})
			}
		})
	}
	for range 2 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				var n int
				if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM t").Scan(&n); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	go func() {
		writers.Wait()
		close(stop)
		readers.Wait()
		close(errs)
	}()
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
}

// TestReadWaitsForACommit holds the gate as a commit does: a read that comes then waits in Go and starts when the
// commit ends, instead of meeting the exclusive lock in SQLite (issue #303).
func TestReadWaitsForACommit(t *testing.T) {
	s := newStore(t)
	done := make(chan error, 1)
	s.write.commit.Lock()
	go func() {
		var n int
		done <- s.db.QueryRowContext(context.Background(), "SELECT count(*) FROM settings").Scan(&n)
	}()
	select {
	case err := <-done:
		t.Fatalf("the read ended during the commit: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	s.write.commit.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestCommitWaitsForReadStarts holds the gate as a read does while it asks SQLite for its shared lock: the commit of
// a transaction and a single write wait until the read has its lock.
func TestCommitWaitsForReadStarts(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.execWrite(ctx, "CREATE TABLE t (i INTEGER)"); err != nil {
		t.Fatal(err)
	}
	for name, write := range map[string]func() error{
		"transaction": func() error {
			return s.inTx(ctx, "a test row", func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "INSERT INTO t (i) VALUES (1)")
				return err
			})
		},
		"statement": func() error { return s.execWrite(ctx, "DELETE FROM t") },
	} {
		done := make(chan error, 1)
		s.write.commit.RLock()
		go func() { done <- write() }()
		select {
		case err := <-done:
			t.Fatalf("%s: the write ended while a read started: %v", name, err)
		case <-time.After(50 * time.Millisecond):
		}
		s.write.commit.RUnlock()
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// TestReadAfterSpillWaitsForTheWrite fills the page cache of a write transaction, so that SQLite writes pages to the
// database file before the commit and holds the exclusive lock until the transaction ends
// (https://www.sqlite.org/lockingv3.html#writing). With the busy handler off, a read meets that lock at once; it then
// tries again in the turn of the writes and reads the committed rows.
func TestReadAfterSpillWaitsForTheWrite(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.execWrite(ctx, "CREATE TABLE t (b BLOB)"); err != nil {
		t.Fatal(err)
	}
	noBusyWait(t, s.db.writable)
	const rows = 100
	read := make(chan error, 1)
	err := s.inTx(ctx, "a large write", func(tx *sql.Tx) error {
		// A cache of 10 pages; -2000 is the default of SQLite (https://www.sqlite.org/pragma.html#pragma_cache_size).
		if _, err := tx.ExecContext(ctx, "PRAGMA cache_size = 10"); err != nil {
			return err
		}
		for range rows {
			if _, err := tx.ExecContext(ctx, "INSERT INTO t (b) VALUES (zeroblob(4096))"); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "PRAGMA cache_size = -2000"); err != nil {
			return err
		}
		var n int
		if err := s.db.writable.QueryRowContext(ctx, "SELECT count(*) FROM t").Scan(&n); !isBusy(err) {
			return fmt.Errorf("a read next to the full cache = %d, %v, want SQLITE_BUSY", n, err)
		}
		go func() {
			var n int
			err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM t").Scan(&n)
			if err == nil && n != rows {
				err = fmt.Errorf("the read found %d rows, want %d", n, rows)
			}
			read <- err
		}()
		select {
		case err := <-read:
			return fmt.Errorf("the read ended before the commit: %v", err)
		case <-time.After(100 * time.Millisecond):
			return nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-read; err != nil {
		t.Fatal(err)
	}
}
