// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// recorder is a LocalHandler that answers each call with "ok\n" after release is closed, and records the callers.
type recorder struct {
	mu      sync.Mutex
	callers []Peer
	errs    []error
	busy    int
	started chan struct{}
	release chan struct{}
}

func newRecorder() *recorder {
	return &recorder{started: make(chan struct{}, 64), release: make(chan struct{})}
}

func (r *recorder) ServeLocal(ctx context.Context, c LocalConn) {
	buf := make([]byte, 1)
	if _, err := io.ReadFull(c, buf); err != nil {
		return
	}
	p, err := c.Caller()
	r.mu.Lock()
	r.callers = append(r.callers, p)
	r.errs = append(r.errs, err)
	r.mu.Unlock()
	r.started <- struct{}{}
	select {
	case <-r.release:
	case <-ctx.Done():
		return
	}
	_, _ = c.Write([]byte("ok\n"))
}

func (r *recorder) Busy(c LocalConn) {
	r.mu.Lock()
	r.busy++
	r.mu.Unlock()
	_, _ = c.Write([]byte("busy\n"))
}

// shortDir returns a new folder with a short path, so the socket fits the 100 bytes on every system.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func noCheck(string, string) error { return nil }

func openTestLocal(t *testing.T, dir string, h LocalHandler) *Local {
	t.Helper()
	l, err := OpenLocal(LocalConfig{Dir: dir, Handler: h, CheckFolder: noCheck, Answering: func(string) bool { return false }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close(context.Background()) })
	return l
}

func TestOpenLocalNeedsHandlerAndCheck(t *testing.T) {
	if _, err := OpenLocal(LocalConfig{Dir: shortDir(t), CheckFolder: noCheck}); err == nil {
		t.Errorf("no handler")
	}
	if _, err := OpenLocal(LocalConfig{Dir: shortDir(t), Handler: newRecorder()}); err == nil {
		t.Errorf("no check")
	}
	want := errors.New("refused by the check")
	_, err := OpenLocal(LocalConfig{Dir: shortDir(t), Handler: newRecorder(),
		CheckFolder: func(string, string) error { return want }})
	if !errors.Is(err, want) {
		t.Errorf("the error of the check: %v", err)
	}
}

func TestLocalServesAndCloses(t *testing.T) {
	r := newRecorder()
	close(r.release)
	l := openTestLocal(t, shortDir(t), r)
	c := dialLocal(t, l)
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "ok\n" {
		t.Errorf("answer %q, %v", got, err)
	}
	_ = c.Close()
	r.mu.Lock()
	p, perr := r.callers[0], r.errs[0]
	r.mu.Unlock()
	checkPeer(t, p, perr)
	if err := l.Close(context.Background()); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := l.Close(context.Background()); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if _, err := os.Lstat(l.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the socket stays after Close: %v", err)
	}
}

func TestLocalBusy(t *testing.T) {
	r := newRecorder()
	l := openTestLocal(t, shortDir(t), r)
	for range MaxLocalCalls {
		c := dialLocal(t, l)
		defer c.Close()
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		<-r.started
	}
	// The connect over the limit gets busy; on Windows its instance then becomes the free one, so a second
	// connect over the limit gets busy as well.
	for i := range 2 {
		c := dialBusy(t, l)
		got := make([]byte, len("busy\n"))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "busy\n" {
			t.Errorf("connect %d over the limit: %q, %v", i, got, err)
		}
		_ = c.Close()
	}
	checkNameHeld(t, l)
	close(r.release)
}

func TestLocalOneMirrorPerFolder(t *testing.T) {
	dir := shortDir(t)
	l := openTestLocal(t, dir, newRecorder())
	_, err := OpenLocal(LocalConfig{Dir: dir, Handler: newRecorder(), CheckFolder: noCheck,
		Answering: func(string) bool { return false }})
	if err == nil || !strings.Contains(err.Error(), "another mirror uses this socket folder") {
		t.Fatalf("a second mirror on the folder: %v", err)
	}
	if _, err := os.Stat(l.Path()); err != nil {
		t.Errorf("the second start touched the socket of the first: %v", err)
	}
	if err := l.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	l2 := openTestLocal(t, dir, newRecorder())
	_ = l2.Close(context.Background())
}

func TestLocalCloseWaitsAtMostABound(t *testing.T) {
	old := closeWait
	closeWait = 50 * time.Millisecond
	t.Cleanup(func() { closeWait = old })
	r := newRecorder()
	l := openTestLocal(t, shortDir(t), r)
	c := dialLocal(t, l)
	defer c.Close()
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	<-r.started
	start := time.Now()
	if err := l.Close(context.Background()); err == nil || !strings.Contains(err.Error(), "calls cut off") ||
		time.Since(start) > 5*time.Second {
		t.Errorf("Close = %v after %v", err, time.Since(start))
	}
}

func TestLocalCloseCutsOffCalls(t *testing.T) {
	r := newRecorder()
	l := openTestLocal(t, shortDir(t), r)
	c := dialLocal(t, l)
	defer c.Close()
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	<-r.started
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := l.Close(ctx); err == nil || !strings.Contains(err.Error(), "calls cut off") {
		t.Errorf("Close = %v", err)
	}
}

// scripted is an acceptor that returns its errors in turn.
type scripted struct {
	errs   []error
	closed bool
}

func (s *scripted) accept() (localConn, error) {
	err := s.errs[0]
	s.errs = s.errs[1:]
	return nil, err
}

func (s *scripted) close() error {
	s.closed = true
	return nil
}

func TestLocalRunRetriesAndStops(t *testing.T) {
	var log strings.Builder
	acc := &scripted{errs: []error{errors.New("too many open files"), &fatalError{err: errors.New("instance check")}}}
	stopped := 0
	l := &Local{acc: acc, log: slog.New(slog.NewTextHandler(&log, nil)), exited: make(chan struct{}),
		conns: map[localConn]struct{}{}, cfg: LocalConfig{Stopped: func() { stopped++ }}}
	l.run()
	if stopped != 1 {
		t.Errorf("the alert of the stop was raised %d times, want 1", stopped)
	}
	if !acc.closed || !strings.Contains(log.String(), "retrying") || !strings.Contains(log.String(),
		"stops until the next start") || !strings.Contains(log.String(), "instance check") {
		t.Errorf("closed %v, log:\n%s", acc.closed, &log)
	}
	if !errors.Is(&fatalError{err: errClosedLocal}, errClosedLocal) {
		t.Errorf("fatalError does not unwrap")
	}
}
