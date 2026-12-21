// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"modernc.org/sqlite"
)

// The writes of one process take their turn in Go before they ask SQLite for the write lock. SQLite keeps no queue
// of the connections that wait for a lock: the busy handler sleeps between tries, up to 100 ms each
// (sqliteDefaultBusyCallback in https://www.sqlite.org/src/file/src/main.c), and a connection that asks between two
// tries of a waiting one takes the lock. Under a steady stream of writes, a waiting write could lose every try until
// its busy timeout ran out, and then fail with SQLITE_BUSY (issue #196). With the turn taken first, the busy timeout
// is left for the locks of reads and of other processes.

// maxTurnWait bounds the wait for the turn. A write that waits longer fails instead of hanging: a function passed to
// WriteAgreed, WriteAudit, or inTx that starts another write of the same Store would otherwise wait for its own
// transaction forever when its context has no end. A commit takes 20 to 30 ms (issue #24), so a minute is a queue of
// more than 2,000 writes.
const maxTurnWait = time.Minute

// errNoTurn means a write did not get its turn within the bound.
var errNoTurn = errors.New("no turn to write within the time limit; the other writes of this process take too " +
	"long, or a write started another write inside its transaction")

// The reads of one process wait in Go for a commit of this process instead of in SQLite. A commit holds the
// exclusive lock of the rollback journal, and a read that meets it waits in the busy handler of SQLite, which sleeps
// up to 100 ms between tries. When the commits of a stream of writes follow each other closely, as they do where a
// commit with its file syncs takes 0.1 s, a waiting read can lose every try until its busy timeout runs out
// (issue #303). A read holds the gate shared while it asks SQLite for its shared lock, and a commit holds it
// exclusive, so a read that comes during a commit starts right after it, before the next commit.
//
// A write transaction whose changes outgrow the page cache takes the exclusive lock before its commit
// (https://www.sqlite.org/lockingv3.html#writing), and a read that meets it can still run out of its busy timeout.
// Such a read tries once more in the turn of the writes, which it gets when that write has ended. A read in a
// function passed to WriteAgreed, WriteAudit, or inTx that meets the lock of its own transaction gets no turn and
// fails after maxTurnWait or when its context ends.

// pool is the connection pool of a Store. Its methods only read, so a write that does not take the turn of the
// writes does not compile: every write goes through execWrite or inTx in this file, the only one that uses writable.
type pool struct {
	writable *sql.DB
	turn     *writeTurn
}

func (p pool) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	rows, err := p.query(ctx, query, args)
	if !isBusy(err) {
		return rows, err
	}
	end, terr := p.turn.take(ctx)
	if terr != nil {
		return nil, errors.Join(err, terr)
	}
	defer end()
	return p.query(ctx, query, args)
}

func (p pool) query(ctx context.Context, query string, args []any) (*sql.Rows, error) {
	p.turn.commit.RLock()
	defer p.turn.commit.RUnlock()
	return p.writable.QueryContext(ctx, query, args...)
}

// QueryRowContext runs the query at once, as database/sql does: Row.Err reports an error of the query before Scan.
func (p pool) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	row := p.queryRow(ctx, query, args)
	if !isBusy(row.Err()) {
		return row
	}
	end, err := p.turn.take(ctx)
	if err != nil {
		return row
	}
	defer end()
	return p.queryRow(ctx, query, args)
}

func (p pool) queryRow(ctx context.Context, query string, args []any) *sql.Row {
	p.turn.commit.RLock()
	defer p.turn.commit.RUnlock()
	return p.writable.QueryRowContext(ctx, query, args...)
}

func (p pool) PingContext(ctx context.Context) error { return p.writable.PingContext(ctx) }

func (p pool) Stats() sql.DBStats { return p.writable.Stats() }

func (p pool) Close() error { return p.writable.Close() }

// isBusy reports whether err is SQLITE_BUSY, a lock that another connection held past the busy timeout
// (https://www.sqlite.org/rescode.html#busy).
func isBusy(err error) bool {
	var e *sqlite.Error
	return errors.As(err, &e) && e.Code()&0xff == sqliteBusy
}

// writeTurn is the turn of the writes of one Store: a channel with room for the one write that runs, the bound of
// the wait for it, and the gate that a commit holds exclusive and a read shared.
type writeTurn struct {
	slot   chan struct{}
	wait   time.Duration
	commit sync.RWMutex
}

func newWriteTurn() *writeTurn { return &writeTurn{slot: make(chan struct{}, 1), wait: maxTurnWait} }

// takeWriteTurn waits until no other write of this Store runs, until ctx ends, or until the bound of the wait, and
// returns the function that ends the turn.
func (s *Store) takeWriteTurn(ctx context.Context) (func(), error) { return s.write.take(ctx) }

// take waits for the turn. The Go runtime queues the goroutines that wait to send on a full channel and gives the
// free place to the one that waited longest (chanrecv in https://go.dev/src/runtime/chan.go), so a write never waits
// behind one that came after it.
func (w *writeTurn) take(ctx context.Context) (func(), error) {
	timer := time.NewTimer(w.wait)
	defer timer.Stop()
	select {
	case w.slot <- struct{}{}:
		return func() { <-w.slot }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("wait for the other writes of this process: %w", ctx.Err())
	case <-timer.C:
		return nil, fmt.Errorf("wait for the other writes of this process for %v: %w", w.wait, errNoTurn)
	}
}

// execWrite runs one statement that writes, in the turn of the writes.
func (s *Store) execWrite(ctx context.Context, query string, args ...any) error {
	end, err := s.takeWriteTurn(ctx)
	if err != nil {
		return err
	}
	defer end()
	s.write.commit.Lock()
	defer s.write.commit.Unlock()
	_, err = s.db.writable.ExecContext(ctx, query, args...)
	return err
}

// inTx runs fn in one transaction, in the turn of the writes, and commits it when fn returns nil and ctx has not
// ended. what names the write in errors.
//
// The transaction begins without the cancellation of ctx: database/sql rolls back a transaction whose context ended
// in a goroutine of its own (Tx.awaitDone, https://go.dev/src/database/sql/sql.go), and the turn could end before
// that rollback released the lock of SQLite. Here the rollback runs before the turn ends. The statements of fn still
// end with ctx.
func (s *Store) inTx(ctx context.Context, what string, fn func(*sql.Tx) error) error {
	end, err := s.takeWriteTurn(ctx)
	if err != nil {
		return fmt.Errorf("begin %s: %w", what, err)
	}
	defer end()
	tx, err := s.db.writable.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		return fmt.Errorf("begin %s: %w", what, err)
	}
	// Runs before end: deferred calls run last in, first out.
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	// database/sql refuses to commit a transaction whose context ended; this one has none, so check ctx here.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("commit %s: %w", what, err)
	}
	if err := s.commit(tx); err != nil {
		return fmt.Errorf("commit %s: %w", what, err)
	}
	return nil
}

// commit commits tx with the gate of the reads held exclusive.
func (s *Store) commit(tx *sql.Tx) error {
	s.write.commit.Lock()
	defer s.write.commit.Unlock()
	return tx.Commit()
}
