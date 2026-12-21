// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"bytes"
	"context"
	"net/netip"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/store"
)

// faultCtx is a context that ends at the n-th check of Done on the goroutine that created it. A sweep over n fails
// each database call of an operation once.
type faultCtx struct {
	context.Context
	g      uint64
	n      int64
	calls  atomic.Int64
	open   chan struct{}
	closed chan struct{}
}

func newFaultCtx(parent context.Context, n int) *faultCtx {
	c := &faultCtx{Context: parent, g: goroutineID(), n: int64(n), open: make(chan struct{}),
		closed: make(chan struct{})}
	close(c.closed)
	return c
}

func (c *faultCtx) Done() <-chan struct{} {
	if goroutineID() != c.g {
		return c.open
	}
	if c.calls.Add(1) > c.n {
		return c.closed
	}
	return c.open
}

func (c *faultCtx) Err() error {
	if c.calls.Load() > c.n {
		return context.Canceled
	}
	return nil
}

// goroutineID returns the id of the calling goroutine from the first line of its stack, "goroutine 7 [running]:".
func goroutineID() uint64 {
	buf := make([]byte, 64)
	buf = buf[:runtime.Stack(buf, false)]
	buf, _ = bytes.CutPrefix(buf, []byte("goroutine "))
	if i := bytes.IndexByte(buf, ' '); i > 0 {
		buf = buf[:i]
	}
	id, _ := strconv.ParseUint(string(buf), 10, 64)
	return id
}

// sweep runs op with a context that ends at the n-th check, for n = 0, 1, and on, until op succeeds. A run that
// fails must change nothing: the count of audit log entries stays.
func (f *fixture) sweep(name string, op func(context.Context) error) {
	f.t.Helper()
	before := f.auditCount()
	for n := range 2000 {
		err := op(newFaultCtx(context.Background(), n))
		if err == nil {
			if n == 0 {
				f.t.Errorf("%s: succeeded with a context that ended at once", name)
			}
			return
		}
		if got := f.auditCount(); got != before {
			f.t.Fatalf("%s: run %d failed and wrote %d audit log entries", name, n, got-before)
		}
	}
	f.t.Fatalf("%s: never succeeded", name)
}

// auditCount returns the number of entries of the audit log.
func (f *fixture) auditCount() int {
	f.t.Helper()
	n := 0
	for _, k := range []audit.Kind{audit.AlertRaise, audit.AlertClear, audit.AlertAcknowledge} {
		n += len(f.entries(k))
	}
	return n
}

// in runs fn in a transaction of the scope of kind.
func (f *fixture) in(ctx context.Context, kind string, fn func(w *store.AuditWriter) error) error {
	return f.a.write(ctx, scopeOf(kind, Subject{}), fn)
}

// TestWritesFailClosed fails each database call of each write once: the write then changes nothing, and the next
// run succeeds.
func TestWritesFailClosed(t *testing.T) {
	f := newFixture(t)
	raiseIn := func(ev Event) func(context.Context) error {
		return func(ctx context.Context) error {
			return f.in(ctx, ev.Kind, func(w *store.AuditWriter) error {
				_, err := f.a.RaiseIn(ctx, w, ev)
				return err
			})
		}
	}
	entry := f.event(audit.FeedUpdate, audit.System)
	f.sweep("insert", raiseIn(Event{Kind: "own-approval", Subject: pkg("m", "p", "1"), Entry: entry,
		Cause: audit.User(1)}))
	f.sweep("fold up", raiseIn(Event{Kind: "own-approval", Subject: pkg("m", "p", "1"), Entry: entry,
		Cause: audit.User(3), Severity: Critical}))
	for i := range MaxActive {
		f.raise(Event{Kind: "feed-update-failed", Subject: Subject{Mirror: "s", Type: strconv.Itoa(i)}})
	}
	f.sweep("summary", raiseIn(Event{Kind: "feed-update-failed", Subject: Subject{Mirror: "s", Type: "x"}}))
	f.sweep("summary fold", raiseIn(Event{Kind: "feed-update-failed", Subject: Subject{Mirror: "s", Type: "y"},
		Severity: Critical}))
	for i := range MaxActive {
		if err := f.a.Clear(context.Background(), "feed-update-failed", Subject{Mirror: "s",
			Type: strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	f.sweep("summary clear", func(ctx context.Context) error {
		return f.in(ctx, "feed-update-failed", func(w *store.AuditWriter) error {
			c, err := f.a.ClearIn(ctx, w, "feed-update-failed", Subject{Mirror: "s", Type: "x"})
			if err == nil && c.what != changeCleared {
				t.Errorf("the summary was not cleared: %+v", c)
			}
			return err
		})
	})
	f.raise(Event{Kind: "local-socket-unavailable"})
	f.sweep("ClearExcept", func(ctx context.Context) error {
		return f.a.ClearExcept(ctx, "local-socket-unavailable",
			nil)
	})
	id := f.only().ID
	by, err := Person(2, "admin", netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	f.sweep("Acknowledge", func(ctx context.Context) error {
		out, err := f.a.Acknowledge(ctx, by, []string{id}, "checked")
		if err == nil && out[0].Err != nil {
			t.Errorf("acknowledge: %v", out[0].Err)
		}
		return err
	})
}

// TestReadsFailClosed fails each database call of each read once: the read then returns the error.
func TestReadsFailClosed(t *testing.T) {
	f := newFixture(t)
	f.raise(Event{Kind: "local-socket-unavailable"})
	if err := f.a.Clear(context.Background(), "local-socket-unavailable", Subject{}); err != nil {
		t.Fatal(err)
	}
	f.raise(Event{Kind: "blob-damaged", Subject: pkg("m", "p", "1")})
	id := f.only().ID
	f.sweep("CheckStates", func(ctx context.Context) error { _, err := f.a.CheckStates(ctx); return err })
	f.sweep("KindCounts", func(ctx context.Context) error { _, err := f.a.KindCounts(ctx); return err })
	f.sweep("Active", func(ctx context.Context) error { _, _, err := f.a.Active(ctx, 10); return err })
	f.sweep("List", func(ctx context.Context) error { _, _, err := f.a.List(ctx, Filter{}, Cursor{}, 10); return err })
	f.sweep("Get", func(ctx context.Context) error { _, err := f.a.Get(ctx, id); return err })
	f.sweep("Sweep", func(ctx context.Context) error { _, err := f.a.Sweep(ctx); return err })
}
