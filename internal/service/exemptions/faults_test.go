// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package exemptions

import (
	"bytes"
	"context"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service"
)

// faultCtx, as in the tests of internal/store, is a context that ends at the n-th check of Done on the goroutine
// that created it. TestDatabaseFails closes the database, which fails the first read; a sweep over n fails each
// later step once too, such as the read of the person behind a machine token after the request was found.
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

// sweep runs op with a context that ends at the n-th check, for n = 0, 1, and on, until op succeeds. Every run
// that fails must fail with internal and leave the audit log as it was: a change that breaks halfway changes
// nothing.
func (f *fixture) sweep(name string, op func(context.Context) error) {
	f.t.Helper()
	before := f.auditCount()
	for n := range 500 {
		err := op(newFaultCtx(f.ctx, n))
		if err == nil {
			if n == 0 {
				f.t.Errorf("%s: succeeded with a context that ended at once", name)
			}
			if f.auditCount() == before {
				f.t.Errorf("%s: no audit log entry", name)
			}
			return
		}
		if code(err) != service.ProblemInternal {
			f.t.Fatalf("%s: run %d failed with %v, want internal", name, n, err)
		}
		if got := f.auditCount(); got != before {
			f.t.Fatalf("%s: run %d failed and wrote %d audit log entries", name, n, got-before)
		}
	}
	f.t.Fatalf("%s: never succeeded", name)
}

// TestDecisionsFailClosed: a decision whose reads or writes fail at any step, such as the check of the token that
// asked or the write of the exemption after the request was decided, is internal and changes nothing.
func TestDecisionsFailClosed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.allowOwn(true)
	approver := f.carol
	approve, reject := f.ask(f.bob, "a", "1.0.0"), f.ask(f.bob, "b", "1.0.0")
	expires := f.now.Add(time.Hour)
	var approved, rejected RequestView
	f.sweep("Approve", func(ctx context.Context) error {
		var err error
		approved, err = f.ops.Approve(ctx, approver, approve.ID, []string{approve.ETag}, body(expires))
		return err
	})
	f.sweep("Reject", func(ctx context.Context) error {
		var err error
		rejected, err = f.ops.Reject(ctx, approver, reject.ID, []string{reject.ETag}, body("not needed"))
		return err
	})
	if approved.State != StateApproved || rejected.State != StateRejected {
		t.Errorf("states %s and %s", approved.State, rejected.State)
	}
	var granted ExemptionView
	f.sweep("Grant", func(ctx context.Context) error {
		var err error
		granted, err = f.ops.Grant(ctx, approver, body(grant("c", "1.0.0", expires)))
		return err
	})
	f.sweep("Revoke", func(ctx context.Context) error {
		return f.ops.Revoke(ctx, approver, granted.ID, []string{granted.ETag})
	})
	if _, err := f.ops.GetExemption(f.ctx, f.alice, granted.ID); code(err) != service.ProblemNotFound {
		t.Errorf("a revoked exemption: %v", err)
	}
	checkOwnApprovalSwept(f, expires)
	checkOtherSweeps(f, expires)
}

// checkOtherSweeps sweeps a request, its withdrawal, and the shortening of an exemption.
func checkOtherSweeps(f *fixture, expires time.Time) {
	f.t.Helper()
	var asked RequestView
	f.sweep("Ask", func(ctx context.Context) error {
		var err error
		// A machine token: the request reads the person behind it, and that read fails once too.
		asked, err = f.ops.Ask(ctx, f.ci, body(AskRequest{Mirror: "npm-main", Package: "w", Version: "1.0.0",
			Reason: "r"}))
		return err
	})
	f.sweep("Withdraw", func(ctx context.Context) error {
		_, err := f.ops.Withdraw(ctx, f.ci, asked.ID, []string{asked.ETag})
		return err
	})
	e, err := f.ops.Grant(f.ctx, f.carol, body(grant("s", "1.0.0", expires)))
	if err != nil {
		f.t.Fatal(err)
	}
	f.sweep("Shorten", func(ctx context.Context) error {
		_, err := f.ops.Shorten(ctx, f.alice, e.ID, []string{e.ETag}, body(expires.Add(-time.Minute)))
		return err
	})
}

// checkOwnApprovalSwept sweeps an own approval: the one run that succeeds raised its alert own-approval in its
// transaction.
func checkOwnApprovalSwept(f *fixture, expires time.Time) {
	f.t.Helper()
	own := f.ask(f.alice, "o", "1.0.0")
	f.sweep("own Approve", func(ctx context.Context) error {
		_, err := f.ops.Approve(ctx, f.alice, own.ID, []string{own.ETag}, body(expires))
		return err
	})
	active, _, err := f.alerts.Active(f.ctx, 10)
	if err != nil {
		f.t.Fatal(err)
	}
	n := 0
	for _, v := range active {
		if v.Kind == alertOwnApproval && v.Subject.Package == "o" {
			n++
		}
	}
	if n != 1 {
		f.t.Errorf("own-approval alerts of the approval: %d, want 1", n)
	}
}
