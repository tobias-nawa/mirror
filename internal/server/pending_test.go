// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"testing"
)

func TestPrepareThenCommit(t *testing.T) {
	s := startServer(t, plainConfig(), echoHandler(), nil)
	old := addr(t, s)
	p, err := s.Prepare(plainConfig())
	if err != nil {
		t.Fatal(err)
	}
	// Nothing changes before the commit: the old port serves, and the new one is open.
	if addr(t, s) != old {
		t.Fatal("Prepare changed the listeners")
	}
	if code, _, _ := get(t, old, request("GET", "/")); code != http.StatusOK {
		t.Fatalf("old port before the commit: %d", code)
	}
	if err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	now := addr(t, s)
	if now == old {
		t.Fatal("the commit kept the old port")
	}
	expectRefused(t, old)
	if code, _, _ := get(t, now, request("GET", "/")); code != http.StatusOK {
		t.Fatalf("new port: %d", code)
	}
	if err := p.Commit(); err == nil {
		t.Error("a second commit was accepted")
	}
	p.Abort()
	if addr(t, s) != now {
		t.Error("an abort after the commit changed the listeners")
	}
}

func TestPrepareThenAbort(t *testing.T) {
	s := startServer(t, plainConfig(), echoHandler(), nil)
	old := addr(t, s)
	p, err := s.Prepare(plainConfig())
	if err != nil {
		t.Fatal(err)
	}
	fresh := p.fresh[0].addr.String()
	p.Abort()
	expectRefused(t, fresh)
	if addr(t, s) != old {
		t.Fatal("an abort changed the listeners")
	}
	if code, _, _ := get(t, old, request("GET", "/")); code != http.StatusOK {
		t.Fatalf("old port after an abort: %d", code)
	}
	if err := p.Commit(); err == nil {
		t.Error("a commit after the abort was accepted")
	}
}

func TestCommitAfterAChange(t *testing.T) {
	s := startServer(t, plainConfig(), echoHandler(), nil)
	p, err := s.Prepare(plainConfig())
	if err != nil {
		t.Fatal(err)
	}
	fresh := p.fresh[0].addr.String()
	if err := s.SetServing(false); err != nil {
		t.Fatal(err)
	}
	if err := p.Commit(); err == nil {
		t.Fatal("a commit after SetServing was accepted")
	}
	expectRefused(t, fresh)
	p, err = s.Prepare(plainConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := p.Commit(); !errors.Is(err, ErrClosed) {
		t.Errorf("a commit after Shutdown = %v", err)
	}
	if _, err := s.Prepare(plainConfig()); !errors.Is(err, ErrClosed) {
		t.Errorf("Prepare after Shutdown = %v", err)
	}
	if _, err := s.PrepareStart(); !errors.Is(err, ErrClosed) {
		t.Errorf("PrepareStart after Shutdown = %v", err)
	}
}

func newServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	s, err := New(cfg, echoHandler(), nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	return s
}

func TestPrepareStart(t *testing.T) {
	s := newServer(t, plainConfig())
	p, err := s.PrepareStart()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Addrs()) != 0 || s.ready() {
		t.Fatal("PrepareStart started the server")
	}
	if err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := get(t, addr(t, s), request("GET", "/readyz")); code != http.StatusOK {
		t.Fatalf("after the commit: %d", code)
	}
	if _, err := s.PrepareStart(); err == nil {
		t.Error("PrepareStart of a started server was accepted")
	}
}

func TestPrepareStartRefuses(t *testing.T) {
	s := newServer(t, plainConfig())
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	// A server that may not serve starts without a listener.
	off := newServer(t, plainConfig())
	if err := off.SetServing(false); err != nil {
		t.Fatal(err)
	}
	p, err := off.PrepareStart()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Commit(); err != nil || len(off.Addrs()) != 0 {
		t.Fatalf("commit = %v, listeners %v", err, off.Addrs())
	}
	// A port in use refuses the start, and the server stays as it was.
	cfg := plainConfig()
	cfg.Port = s.Addrs()[0].Port()
	used := newServer(t, cfg)
	if _, err := used.PrepareStart(); err == nil {
		t.Fatal("PrepareStart on a port in use was accepted")
	}
	if err := used.Start(); err == nil {
		t.Error("Start on a port in use was accepted")
	}
	// Two starts at once: the later commit is refused and closes its listeners.
	twice := newServer(t, plainConfig())
	first, err := twice.PrepareStart()
	if err != nil {
		t.Fatal(err)
	}
	second, err := twice.PrepareStart()
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := second.Commit(); err == nil {
		t.Error("the second start was accepted")
	}
}
