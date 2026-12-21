// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestWriteWaitsForItsTurn holds the turn of the writes and starts each kind of write with a context that ends: the
// write waits for the turn, not for the lock of SQLite, and fails with the error of its context.
func TestWriteWaitsForItsTurn(t *testing.T) {
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	end, err := s.takeWriteTurn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	writes := []struct {
		name  string
		write func(context.Context) error
	}{
		{"statement", func(ctx context.Context) error { return s.PutSumDBCache(ctx, "lookup/a", []byte("answer")) }},
		{"transaction", func(ctx context.Context) error {
			return s.WriteAgreed(ctx, func(*Agreed) error { return nil })
		}},
		{"feed source", func(ctx context.Context) error {
			return s.PutFeedSource(ctx, FeedSource{Ecosystem: "Go", ReadAt: time.Now()})
		}},
	}
	for _, w := range writes {
		t.Run(w.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
			defer cancel()
			if err := w.write(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("write while another one has the turn = %v, want the deadline of its context", err)
			}
		})
	}
	end()
	if err := writes[0].write(context.Background()); err != nil {
		t.Errorf("write after the turn ended = %v", err)
	}
}

// TestTurnWaitIsBounded starts a write inside the transaction of another, which waits for its own turn: it fails
// after the bound of the wait instead of hanging, and the store writes again afterward.
func TestTurnWaitIsBounded(t *testing.T) {
	if got := newWriteTurn().wait; got != maxTurnWait {
		t.Errorf("the wait for the turn is bounded at %v, want %v", got, maxTurnWait)
	}
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	s.write.wait = 20 * time.Millisecond
	ctx := context.Background()
	err := s.WriteAgreed(ctx, func(*Agreed) error {
		return s.PutSumDBCache(ctx, "lookup/nested", []byte("answer"))
	})
	if !errors.Is(err, errNoTurn) {
		t.Fatalf("a write inside a transaction = %v, want %v", err, errNoTurn)
	}
	if err := s.PutSumDBCache(ctx, "lookup/after", []byte("answer")); err != nil {
		t.Errorf("the write after it = %v", err)
	}
}

// TestCanceledWriteEndsBeforeTheNext cancels a transaction while it runs and starts the next write at once, with
// the busy handler of SQLite turned off. database/sql rolls back a transaction whose context ended in a goroutine of
// its own (Tx.awaitDone, https://go.dev/src/database/sql/sql.go), so the turn must not end before the rollback
// released the lock of SQLite.
func TestCanceledWriteEndsBeforeTheNext(t *testing.T) {
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	noBusyWait(t, s.db.writable)
	errStop := errors.New("stop")
	for i := range 200 {
		ctx, cancel := context.WithCancel(context.Background())
		err := s.WriteAgreed(ctx, func(a *Agreed) error {
			if err := a.SetSetting(ctx, Setting{Key: "k", Value: "v", ChangedBy: "local:test",
				ChangedAt: time.Now()}); err != nil {
				return err
			}
			cancel()
			// Let the rollback goroutine of database/sql start before WriteAgreed rolls back itself.
			runtime.Gosched()
			return errStop
		})
		if !errors.Is(err, errStop) {
			t.Fatalf("round %d: WriteAgreed = %v, want the error of fn", i, err)
		}
		if err := s.PutSumDBCache(context.Background(), fmt.Sprintf("lookup/%d", i), []byte("answer")); err != nil {
			t.Fatalf("round %d: the write after a canceled one = %v", i, err)
		}
	}
}

// TestCanceledWriteDoesNotCommit ends the context of a transaction whose function returns nil: the transaction
// begins without the cancellation of its context, so inTx itself must refuse to commit it.
func TestCanceledWriteDoesNotCommit(t *testing.T) {
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	err := s.WriteAgreed(ctx, func(a *Agreed) error {
		err := a.SetSetting(ctx, Setting{Key: "k", Value: "v", ChangedBy: "local:test", ChangedAt: time.Now()})
		cancel()
		return err
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("WriteAgreed after its context ended = %v, want %v", err, context.Canceled)
	}
	if _, err := s.Setting(context.Background(), "k"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the setting of a canceled transaction: %v, want %v", err, ErrNotFound)
	}
}

// TestWritesTakeTheTurn keeps the writable pool in writeturn.go. The compiler refuses a write through the read
// methods of pool; the field writable is the one way around them that the compiler cannot see, because a field is
// open to the whole package.
func TestWritesTakeTheTurn(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "writeturn.go" {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), ".writable") {
			t.Errorf("%s uses the writable pool; write through execWrite or inTx", name)
		}
	}
}

// TestCloseAfterCanceledWrite closes the store right after a write whose context ended: database/sql then rolls the
// transaction back in a goroutine of its own, which can still hold the connection, and with it the database file and
// its journal, when Close runs.
func TestCloseAfterCanceledWrite(t *testing.T) {
	dir := tempDir(t)
	key := writeKey(t, dir, "database.key")
	errStop := errors.New("stop")
	for i := range 20 {
		s := mustOpen(t, filepath.Join(dir, "mirror-"+strconv.Itoa(i)+".db"), key)
		ctx, cancel := context.WithCancel(context.Background())
		err := s.WriteAgreed(ctx, func(a *Agreed) error {
			if err := a.SetSetting(ctx, Setting{Key: "k", Value: "v", ChangedBy: "local:test",
				ChangedAt: time.Now()}); err != nil {
				return err
			}
			cancel()
			// Let the rollback goroutine of database/sql start before WriteAgreed rolls back itself.
			runtime.Gosched()
			return errStop
		})
		if !errors.Is(err, errStop) {
			t.Fatalf("WriteAgreed = %v, want the error of fn", err)
		}
		mustClose(t, s)
	}
}
