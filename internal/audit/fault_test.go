// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"bytes"
	"context"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
)

// faultCtx, as in the tests of internal/auth, is a context that ends at the n-th check of Done on the goroutine
// that created it. A sweep over n makes each database step of an operation fail once, which no real database does
// on demand. Other goroutines, such as those that database/sql and the driver start to watch a context, see a
// context that never ends: their timing would make the failing step random.
type faultCtx struct {
	context.Context
	g      uint64
	n      int64
	calls  atomic.Int64
	open   chan struct{}
	closed chan struct{}
}

func newFaultCtx(n int) *faultCtx {
	c := &faultCtx{Context: context.Background(), g: goroutineID(), n: int64(n), open: make(chan struct{}),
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

// sweep runs op with a context that ends at the n-th check, for n = 0, 1, and on, until op succeeds, and returns
// how many runs failed. A run that fails must not leave part of its writes behind: the callers check that the
// operation, once it succeeds, finds the state it started from.
func sweep(t *testing.T, name string, op func(context.Context) error) int {
	t.Helper()
	for n := range 500 {
		if err := op(newFaultCtx(n)); err == nil {
			if n == 0 {
				t.Errorf("%s: succeeded with a context that ended at once", name)
			}
			return n
		}
	}
	t.Fatalf("%s: never succeeded", name)
	return 0
}
