// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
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

// pool is the connection pool of a Store. Its methods only read, so a write that does not take the turn of the
// writes does not compile: every write goes through execWrite or inTx in this file, the only one that uses writable.
type pool struct {
	writable *sql.DB
}

func (p pool) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return p.writable.QueryContext(ctx, query, args...)
}

func (p pool) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return p.writable.QueryRowContext(ctx, query, args...)
}

func (p pool) PingContext(ctx context.Context) error { return p.writable.PingContext(ctx) }

func (p pool) Stats() sql.DBStats { return p.writable.Stats() }

func (p pool) Close() error { return p.writable.Close() }

// writeTurn is the turn of the writes of one Store: a channel with room for the one write that runs, and the bound
// of the wait for it.
type writeTurn struct {
	slot chan struct{}
	wait time.Duration
}

func newWriteTurn() writeTurn { return writeTurn{slot: make(chan struct{}, 1), wait: maxTurnWait} }

// takeWriteTurn waits until no other write of this Store runs, until ctx ends, or until the bound of the wait, and
// returns the function that ends the turn. The Go runtime queues the goroutines that wait to send on a full channel
// and gives the free place to the one that waited longest (chanrecv in https://go.dev/src/runtime/chan.go), so a
// write never waits behind one that came after it.
func (s *Store) takeWriteTurn(ctx context.Context) (func(), error) {
	timer := time.NewTimer(s.write.wait)
	defer timer.Stop()
	select {
	case s.write.slot <- struct{}{}:
		return func() { <-s.write.slot }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("wait for the other writes of this process: %w", ctx.Err())
	case <-timer.C:
		return nil, fmt.Errorf("wait for the other writes of this process for %v: %w", s.write.wait, errNoTurn)
	}
}

// execWrite runs one statement that writes, in the turn of the writes.
func (s *Store) execWrite(ctx context.Context, query string, args ...any) error {
	end, err := s.takeWriteTurn(ctx)
	if err != nil {
		return err
	}
	defer end()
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
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s: %w", what, err)
	}
	return nil
}
