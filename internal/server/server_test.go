// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestStartServes(t *testing.T) {
	s := startServer(t, plainConfig(), echoHandler(), nil)
	code, body, _ := get(t, addr(t, s), request("GET", "/x"))
	if code != http.StatusOK || !strings.HasPrefix(body, "127.0.0.1 yes 0") {
		t.Fatalf("got %d %q", code, body)
	}
}

func TestStartTwiceFails(t *testing.T) {
	s := startServer(t, plainConfig(), echoHandler(), nil)
	if err := s.Start(); err == nil || !strings.Contains(err.Error(), "already started") {
		t.Fatalf("second Start: %v", err)
	}
}

func TestStartBindFailure(t *testing.T) {
	first := startServer(t, plainConfig(), echoHandler(), nil)
	cfg := plainConfig()
	cfg.Port = first.Addrs()[0].Port()
	s, err := New(cfg, echoHandler(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err == nil || !strings.Contains(err.Error(), "listen on 127.0.0.1") {
		t.Fatalf("Start on a used port: %v", err)
	}
	if len(s.Addrs()) != 0 {
		t.Fatalf("a failed start left listeners open: %v", s.Addrs())
	}
}

// closeRecorder is a listener that records whether it was closed.
type closeRecorder struct {
	net.Listener
	closed atomic.Bool
}

func (c *closeRecorder) Close() error {
	c.closed.Store(true)
	return c.Listener.Close()
}

// TestStartBindFailureClosesTheOthers fails the second address in the listen function, so the test needs no port
// that another process holds or leaves free.
func TestStartBindFailureClosesTheOthers(t *testing.T) {
	cfg := plainConfig()
	cfg.Addresses = []netip.Addr{loopback, netip.IPv6Loopback()}
	s, err := New(cfg, echoHandler(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var opened []*closeRecorder
	s.listen = func(ctx context.Context, network, address string) (net.Listener, error) {
		if network == "tcp6" {
			return nil, errors.New("address already in use")
		}
		ln, err := listenTCP(ctx, network, address)
		if err != nil {
			return nil, err
		}
		r := &closeRecorder{Listener: ln}
		opened = append(opened, r)
		return r, nil
	}
	err = s.Start()
	if err == nil {
		_ = s.Shutdown(context.Background())
		t.Fatal("Start succeeded although the second address failed")
	}
	if !strings.Contains(err.Error(), "address already in use") {
		t.Errorf("Start = %v, want the error of the second address", err)
	}
	if len(opened) != 1 || !opened[0].closed.Load() {
		t.Fatalf("%d listeners opened, closed: %v; want the first one opened and closed", len(opened),
			len(opened) == 1 && opened[0].closed.Load())
	}
	if got := s.Addrs(); len(got) != 0 {
		t.Errorf("Addrs = %v after a failed start, want none", got)
	}
}

func TestPlainHTTPWarning(t *testing.T) {
	var logs logBuffer
	s, err := New(plainConfig(), echoHandler(), nil, logs.logger())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Shutdown(context.Background()) }()
	if !strings.Contains(logs.String(), "port serves plain HTTP") {
		t.Fatalf("no warning for plain HTTP; log: %s", logs.String())
	}
}

func TestSetServingFalseClosesListeners(t *testing.T) {
	s := startServer(t, plainConfig(), echoHandler(), nil)
	address := addr(t, s)

	// A connection that has sent nothing is still open after the switch and gets 503.
	waiting := dial(t, address)
	// An idle keep-alive connection is closed by the switch.
	idle := dial(t, address)
	idleReader := bufio.NewReader(idle)
	if resp := roundTrip(t, idle, idleReader, request("GET", "/")); resp.StatusCode != http.StatusOK {
		t.Fatalf("first request: %d", resp.StatusCode)
	}
	waitAccepted(t, s, 2)
	waitIdle(t)

	if err := s.SetServing(false); err != nil {
		t.Fatal(err)
	}
	expectRefused(t, address)
	if _, err := idleReader.ReadByte(); err == nil {
		t.Fatal("idle connection still open")
	}
	resp := roundTrip(t, waiting, bufio.NewReader(waiting), request("GET", "/"))
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != retryAfterSeconds {
		t.Fatalf("on an open connection: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if !resp.Close {
		t.Fatal("the 503 keeps the connection open")
	}
	if len(s.Addrs()) != 0 {
		t.Fatalf("Addrs after SetServing(false): %v", s.Addrs())
	}
	if err := s.SetServing(false); err != nil {
		t.Fatalf("second SetServing(false): %v", err)
	}
}

// waitIdle gives the server time to mark a connection idle after its response.
func waitIdle(t *testing.T) {
	t.Helper()
	time.Sleep(50 * time.Millisecond)
}

func TestSetServingTrueReopens(t *testing.T) {
	cfg := plainConfig()
	s := startServer(t, cfg, echoHandler(), nil)
	cfg.Port = s.Addrs()[0].Port()
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	address := addr(t, s)
	if err := s.SetServing(false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetServing(true); err != nil {
		t.Fatal(err)
	}
	if got := addr(t, s); got != address {
		t.Fatalf("reopened on %s, want %s", got, address)
	}
	if code, _, _ := get(t, address, request("GET", "/")); code != http.StatusOK {
		t.Fatalf("after reopen: %d", code)
	}
	if err := s.SetServing(true); err != nil {
		t.Fatalf("second SetServing(true): %v", err)
	}
}

func TestSetServingTrueBindFailure(t *testing.T) {
	cfg := plainConfig()
	s := startServer(t, cfg, echoHandler(), nil)
	cfg.Port = s.Addrs()[0].Port()
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.SetServing(false); err != nil {
		t.Fatal(err)
	}
	other := startServer(t, cfg, echoHandler(), nil)
	if err := s.SetServing(true); err == nil {
		t.Fatal("SetServing(true) on a used port succeeded")
	}
	if len(s.Addrs()) != 0 {
		t.Fatal("a failed reopen left a listener")
	}
	if code, _, _ := get(t, addr(t, other), request("GET", "/livez")); code != http.StatusOK {
		t.Fatalf("the other server: %d", code)
	}
}

func TestSetServingBeforeStart(t *testing.T) {
	s, err := New(plainConfig(), echoHandler(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetServing(false); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Shutdown(context.Background()) }()
	if len(s.Addrs()) != 0 {
		t.Fatal("a server that may not serve opened a listener")
	}
	if err := s.SetServing(true); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := get(t, addr(t, s), request("GET", "/")); code != http.StatusOK {
		t.Fatalf("got %d", code)
	}
}

// blockingHandler holds every request until release is closed.
func blockingHandler(started chan<- struct{}, release <-chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
		_, _ = io.WriteString(w, "done")
	})
}

func TestShutdownDrains(t *testing.T) {
	started, release := make(chan struct{}, 1), make(chan struct{})
	s := startServer(t, plainConfig(), blockingHandler(started, release), nil)
	address := addr(t, s)
	c := dial(t, address)
	if _, err := io.WriteString(c, request("GET", "/")); err != nil {
		t.Fatal(err)
	}
	<-started
	done := make(chan error, 1)
	go func() { done <- s.Shutdown(context.Background()) }()
	time.Sleep(50 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("Shutdown returned before the request finished: %v", err)
	default:
	}
	expectRefused(t, address)
	close(release)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("drained request: %v %v", resp, err)
	}
	_ = resp.Body.Close()
	if err := <-done; err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	checkClosed(t, s)
}

func TestShutdownDeadline(t *testing.T) {
	started, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	s := startServer(t, plainConfig(), blockingHandler(started, release), nil)
	c := dial(t, addr(t, s))
	if _, err := io.WriteString(c, request("GET", "/")); err != nil {
		t.Fatal(err)
	}
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := s.Shutdown(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v, want the deadline", err)
	}
	expectClosed(t, c)
}

// checkClosed checks that every method refuses after Shutdown.
func checkClosed(t *testing.T, s *Server) {
	t.Helper()
	if err := s.Start(); !errors.Is(err, ErrClosed) {
		t.Errorf("Start: %v", err)
	}
	if err := s.SetServing(true); !errors.Is(err, ErrClosed) {
		t.Errorf("SetServing: %v", err)
	}
	if err := s.Reload(plainConfig()); !errors.Is(err, ErrClosed) {
		t.Errorf("Reload: %v", err)
	}
	if err := s.Shutdown(context.Background()); err != nil {
		t.Errorf("second Shutdown: %v", err)
	}
}

func TestShutdownBeforeStart(t *testing.T) {
	s, err := New(plainConfig(), echoHandler(), nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkClosed(t, s)
}

func TestReloadToNewPort(t *testing.T) {
	s := startServer(t, plainConfig(), echoHandler(), nil)
	old := addr(t, s)
	keep := dial(t, old)
	keepReader := bufio.NewReader(keep)
	waitAccepted(t, s, 1)
	if err := s.Reload(plainConfig()); err != nil {
		t.Fatal(err)
	}
	now := addr(t, s)
	if now == old {
		t.Fatalf("reload with port 0 kept %s", old)
	}
	expectRefused(t, old)
	if code, _, _ := get(t, now, request("GET", "/")); code != http.StatusOK {
		t.Fatalf("new port: %d", code)
	}
	// A connection that was open before the reload finishes its request, then closes.
	resp := roundTrip(t, keep, keepReader, request("GET", "/"))
	if resp.StatusCode != http.StatusOK || !resp.Close {
		t.Fatalf("old connection: %d, close %v", resp.StatusCode, resp.Close)
	}
}

func TestReloadKeepsPortAndAppliesLimits(t *testing.T) {
	cfg := plainConfig()
	s := startServer(t, cfg, echoHandler(), nil)
	cfg.Port = s.Addrs()[0].Port()
	cfg.Limits.MaxBodyBytes = 4
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	address := addr(t, s)
	if address != netip.AddrPortFrom(loopback, cfg.Port).String() {
		t.Fatalf("reload moved the port to %s", address)
	}
	code, _, _ := get(t, address, request("POST", "/", "Content-Length: 5")+"12345")
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("new body limit not applied: %d", code)
	}
}

func TestReloadBindFailureKeepsOldState(t *testing.T) {
	other := startServer(t, plainConfig(), echoHandler(), nil)
	s := startServer(t, plainConfig(), echoHandler(), nil)
	old := addr(t, s)
	cfg := plainConfig()
	cfg.Port = other.Addrs()[0].Port()
	if err := s.Reload(cfg); err == nil || !strings.Contains(err.Error(), "reload") {
		t.Fatalf("Reload to a used port: %v", err)
	}
	if addr(t, s) != old {
		t.Fatal("a failed reload changed the listeners")
	}
	if code, _, _ := get(t, old, request("GET", "/")); code != http.StatusOK {
		t.Fatalf("old port after a failed reload: %d", code)
	}
	cfg.TLS = "bad"
	if err := s.Reload(cfg); err == nil {
		t.Fatal("Reload accepted a bad config")
	}
}

func TestReloadWhileNotServing(t *testing.T) {
	s := startServer(t, plainConfig(), echoHandler(), nil)
	if err := s.SetServing(false); err != nil {
		t.Fatal(err)
	}
	cfg := plainConfig()
	cfg.Limits.MaxBodyBytes = 4
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if len(s.Addrs()) != 0 {
		t.Fatal("reload opened a listener while not serving")
	}
	if err := s.SetServing(true); err != nil {
		t.Fatal(err)
	}
	code, _, _ := get(t, addr(t, s), request("POST", "/", "Content-Length: 5")+"12345")
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("config of the reload not applied: %d", code)
	}
}

func TestReadinessChanges(t *testing.T) {
	var ready atomic.Bool
	s := startServer(t, plainConfig(), echoHandler(), ready.Load)
	address := addr(t, s)
	for _, want := range []bool{false, true, false} {
		ready.Store(want)
		code, body, _ := get(t, address, request("GET", "/readyz"))
		if (code == http.StatusOK) != want {
			t.Fatalf("ready %v: /readyz %d %q", want, code, body)
		}
		// Readiness only steers /readyz; the port still serves.
		if code, _, _ := get(t, address, request("GET", "/")); code != http.StatusOK {
			t.Fatalf("ready %v: / %d", want, code)
		}
	}
}

func TestBothFamilies(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback on this host")
	}
	_ = ln.Close()
	cfg := plainConfig()
	cfg.Addresses = []netip.Addr{loopback, netip.IPv6Loopback()}
	s := startServer(t, cfg, echoHandler(), nil)
	addrs := s.Addrs()
	if len(addrs) != 2 || !addrs[1].Addr().Is6() {
		t.Fatalf("Addrs: %v", addrs)
	}
	_, body, _ := get(t, addrs[1].String(), request("GET", "/"))
	if !strings.HasPrefix(body, "::1 yes") {
		t.Fatalf("client address over IPv6: %q", body)
	}
}

func TestRetiredGenerationsArePruned(t *testing.T) {
	s := startServer(t, plainConfig(), echoHandler(), nil)
	if got := s.live.listeners[0].Addr().String(); got != addr(t, s) {
		t.Fatalf("listener address %s, want %s", got, addr(t, s))
	}
	open := dial(t, addr(t, s))
	waitAccepted(t, s, 1)
	if err := s.Reload(plainConfig()); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	draining := len(s.drains)
	s.mu.Unlock()
	if draining != 1 {
		t.Fatalf("draining generations: %d, want 1 while a connection is open", draining)
	}
	_ = open.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := s.Reload(plainConfig()); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		draining = len(s.drains)
		s.mu.Unlock()
		if draining == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("draining generations: %d after the connection closed", draining)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
