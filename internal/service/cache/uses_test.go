// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cache

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// fakeWriter keeps what Uses writes, and fails while fail is set.
type fakeWriter struct {
	mu      sync.Mutex
	fail    error
	stored  []store.BlobServe
	batches [][]store.BlobServe
}

func (w *fakeWriter) RecordStoredBlob(_ context.Context, b store.BlobServe) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fail != nil {
		return w.fail
	}
	w.stored = append(w.stored, b)
	return nil
}

func (w *fakeWriter) RecordBlobServes(_ context.Context, serves []store.BlobServe) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fail != nil {
		return w.fail
	}
	w.batches = append(w.batches, serves)
	return nil
}

func (w *fakeWriter) setFail(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.fail = err
}

// served returns every serve written, in batches.
func (w *fakeWriter) served() []store.BlobServe {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []store.BlobServe
	for _, b := range w.batches {
		out = append(out, b...)
	}
	return out
}

// clock is a time that a test moves.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newUses() (*Uses, *fakeWriter, *clock) {
	w, c := &fakeWriter{}, &clock{t: time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)}
	return New(w, c.now), w, c
}

func flush(t *testing.T, u *Uses) {
	t.Helper()
	if dropped, err := u.Flush(context.Background()); err != nil || dropped != 0 {
		t.Fatalf("Flush = %d, %v", dropped, err)
	}
}

// TestServesWithinAStep: a store writes at once; serves within Step of the last write or queue write nothing, and
// a serve after Step is written with its time.
func TestServesWithinAStep(t *testing.T) {
	u, w, c := newUses()
	if err := u.Stored(context.Background(), "m", "a", 7); err != nil {
		t.Fatal(err)
	}
	if len(w.stored) != 1 || w.stored[0] != (store.BlobServe{Mirror: "m", SHA256: "a", Size: 7, At: c.now()}) {
		t.Fatalf("stored = %+v", w.stored)
	}
	u.Served("m", "a", 7)
	c.add(Step - time.Second)
	u.Served("m", "a", 7)
	flush(t, u)
	if got := w.served(); len(got) != 0 {
		t.Fatalf("serves within a step of the store were written: %+v", got)
	}
	c.add(time.Second)
	u.Served("m", "a", 7)
	u.Served("n", "a", 7)
	c.add(time.Minute)
	u.Served("m", "a", 7)
	flush(t, u)
	got := w.served()
	if len(got) != 2 {
		t.Fatalf("written = %+v, want the first serve of m after the step and the serve of n", got)
	}
	for _, b := range got {
		if !b.At.Equal(c.now().Add(-time.Minute)) {
			t.Errorf("serve of %s at %v, want the first serve of the step", b.Mirror, b.At)
		}
	}
	flush(t, u)
	if n := len(w.served()); n != 2 {
		t.Errorf("a flush without serves wrote %d", n-2)
	}
}

// TestFlushForgetsOldUses: a flush drops the uses recorded more than Step ago, so the map holds only recent ones.
func TestFlushForgetsOldUses(t *testing.T) {
	u, _, c := newUses()
	u.Served("m", "a", 1)
	c.add(Step / 2)
	u.Served("m", "b", 1)
	c.add(Step/2 + time.Second)
	flush(t, u)
	if _, ok := u.recorded[key{"m", "a"}]; ok {
		t.Error("a use recorded more than a step ago is kept")
	}
	if _, ok := u.recorded[key{"m", "b"}]; !ok {
		t.Error("a use recorded within the step is dropped")
	}
}

// TestFlushInBatches: a flush writes at most batchSize serves per call of the writer.
func TestFlushInBatches(t *testing.T) {
	u, w, _ := newUses()
	for i := range batchSize + 1 {
		u.Served("m", fmt.Sprint(i), 1)
	}
	flush(t, u)
	if len(w.batches) != 2 || len(w.batches[0])+len(w.batches[1]) != batchSize+1 {
		t.Errorf("batches of %d serves: %d", batchSize+1, len(w.batches))
	}
}

// TestFlushFails: a failed write queues its serves again, and a later serve of the same use keeps its time over a
// requeue; a failed store is returned and marks nothing as recorded.
func TestFlushFails(t *testing.T) {
	u, w, c := newUses()
	broken := errors.New("disk I/O error")
	w.setFail(broken)
	if err := u.Stored(context.Background(), "m", "s", 1); !errors.Is(err, broken) {
		t.Errorf("Stored = %v", err)
	}
	u.Served("m", "a", 1)
	u.Served("m", "b", 1)
	u.mu.Lock()
	batch := []store.BlobServe{u.pending[key{"m", "a"}], u.pending[key{"m", "b"}]}
	u.mu.Unlock()
	if _, err := u.Flush(context.Background()); !errors.Is(err, broken) {
		t.Fatalf("Flush = %v", err)
	}
	c.add(Step)
	u.Served("m", "a", 1)
	u.requeue(batch)
	w.setFail(nil)
	flush(t, u)
	got := w.served()
	if len(got) != 2 {
		t.Fatalf("written = %+v", got)
	}
	for _, b := range got {
		if b.SHA256 == "a" && !b.At.Equal(c.now()) {
			t.Errorf("the serve of a at %v, want the later one", b.At)
		}
	}
}

// TestQueueBound: past maxPending a new serve is dropped and counted, and a requeue drops what does not fit.
func TestQueueBound(t *testing.T) {
	u, w, _ := newUses()
	for i := range maxPending {
		u.Served("m", fmt.Sprint(i), 1)
	}
	u.Served("m", "0", 1)
	u.Served("m", "over", 1)
	u.requeue([]store.BlobServe{{Mirror: "m", SHA256: "1"}, {Mirror: "m", SHA256: "again"}})
	dropped, err := u.Flush(context.Background())
	if err != nil || dropped != 2 {
		t.Fatalf("Flush = %d, %v; want 2 dropped", dropped, err)
	}
	if n := len(w.served()); n != maxPending {
		t.Errorf("written %d, want %d", n, maxPending)
	}
	u.Served("m", "late", 1)
	u.mu.Lock()
	u.dropped = 3
	u.mu.Unlock()
	if err := u.flushAll(context.Background()); err == nil || !strings.Contains(err.Error(), "3 serves") {
		t.Errorf("flushAll = %v", err)
	}
}

// TestRun: Run flushes on its interval, reports a failed flush, and flushes once more when its context ends.
func TestRun(t *testing.T) {
	u, w, _ := newUses()
	w.setFail(errors.New("database is locked"))
	u.Served("m", "a", 1)
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 100)
	done := make(chan struct{})
	go func() {
		u.Run(ctx, time.Millisecond, func(err error) {
			select {
			case errs <- err:
			default:
			}
		})
		close(done)
	}()
	if err := <-errs; err == nil {
		t.Fatal("no error")
	}
	w.setFail(nil)
	deadline := time.Now().Add(10 * time.Second)
	for len(w.served()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(w.served()) != 1 {
		t.Fatal("the serve was not written after the write worked again")
	}
	w.setFail(errors.New("database is closed"))
	u.Served("m", "b", 1)
	cancel()
	<-done
	u.mu.Lock()
	_, waits := u.pending[key{"m", "b"}]
	u.mu.Unlock()
	if !waits {
		t.Error("the serve of the failed last flush is lost")
	}
	if err := u.Final(context.Background()); err == nil {
		t.Error("Final passed with a failing writer")
	}
}
