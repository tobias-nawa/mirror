// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"fmt"
)

// The writes of one process take their turn in Go before they ask SQLite for the write lock. SQLite keeps no queue
// of the connections that wait for a lock: the busy handler sleeps between tries, up to 100 ms each
// (sqliteDefaultBusyCallback in https://www.sqlite.org/src/file/src/main.c), and a connection that asks between two
// tries of a waiting one takes the lock. Under a steady stream of writes, a waiting write could lose every try until
// its busy timeout ran out, and then fail with SQLITE_BUSY (issue #196). With the turn taken first, the busy timeout
// is left for the locks of reads and of other processes.

// newWriteTurn returns the turn of the writes of one Store: a channel with room for the one write that runs.
func newWriteTurn() chan struct{} { return make(chan struct{}, 1) }

// takeWriteTurn waits until no other write of this Store runs, or until ctx ends, and returns the function that ends
// the turn. The Go runtime queues the goroutines that wait to send on a full channel and gives the free place to the
// one that waited longest (chanrecv in https://go.dev/src/runtime/chan.go), so a write never waits behind one that
// came after it.
//
// A function passed to WriteAgreed, WriteAudit, or inTx must not start another write of the same Store: that write
// would wait for the turn of its own transaction until its context ends.
func (s *Store) takeWriteTurn(ctx context.Context) (func(), error) {
	select {
	case s.write <- struct{}{}:
		return func() { <-s.write }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("wait for the other writes of this process: %w", ctx.Err())
	}
}

// execWrite runs one statement that writes, in the turn of the writes.
func (s *Store) execWrite(ctx context.Context, query string, args ...any) error {
	end, err := s.takeWriteTurn(ctx)
	if err != nil {
		return err
	}
	defer end()
	_, err = s.db.ExecContext(ctx, query, args...)
	return err
}

// inTx runs fn in one transaction, in the turn of the writes, and commits it when fn returns nil. what names the
// write in errors.
func (s *Store) inTx(ctx context.Context, what string, fn func(*sql.Tx) error) error {
	end, err := s.takeWriteTurn(ctx)
	if err != nil {
		return fmt.Errorf("begin %s: %w", what, err)
	}
	defer end()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s: %w", what, err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s: %w", what, err)
	}
	return nil
}
