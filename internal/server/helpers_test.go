// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// logBuffer collects log output for tests that check a warning.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *logBuffer) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(b, nil))
}

// plainConfig is a port on 127.0.0.1, a free port, plain HTTP, and the health endpoints.
func plainConfig() Config {
	return Config{Name: "repository", Addresses: []netip.Addr{loopback}, TLS: TLSOff, Health: true}
}

// echoHandler answers with the client address of the request and the bytes of the body it could read.
func echoHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, ok := ClientAddr(r.Context())
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			http.Error(w, "body: "+err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		_, _ = io.WriteString(w, addr.String()+" "+boolWord(ok)+" "+strconv.FormatInt(n, 10)+" "+r.Header.Get("X-Forwarded-For"))
	})
}

func boolWord(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// startServer starts a server and shuts it down at the end of the test.
func startServer(t *testing.T, cfg Config, h http.Handler, ready func() bool) *Server {
	t.Helper()
	s, err := New(cfg, h, ready, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(ctx)
	})
	return s
}

// addr returns the first listener address of a server.
func addr(t *testing.T, s *Server) string {
	t.Helper()
	a := s.Addrs()
	if len(a) == 0 {
		t.Fatal("server has no listener")
	}
	return a[0].String()
}

// waitAccepted waits until the live generation of a server holds n connections. A dial returns once the system has
// queued the connection, before the server accepted it, and closing a listener resets the queued ones; a test that
// needs a connection to survive a reload or SetServing(false) waits here first.
func waitAccepted(t *testing.T, s *Server, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		g := s.live
		s.mu.Unlock()
		g.mu.Lock()
		got := len(g.conns)
		g.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server accepted %d connections, want %d", got, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// dial opens a TCP connection to the server.
func dial(t *testing.T, address string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", address, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

// roundTrip writes raw bytes to a connection and reads one response.
func roundTrip(t *testing.T, c net.Conn, br *bufio.Reader, raw string) *http.Response {
	t.Helper()
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatalf("write: %v", err)
	}
	method, _, _ := strings.Cut(raw, " ")
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp
}

// get sends one request on a new connection and returns the status and the body.
func get(t *testing.T, address, raw string) (int, string, http.Header) {
	t.Helper()
	c := dial(t, address)
	resp := roundTrip(t, c, bufio.NewReader(c), raw)
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

func request(method, path string, headers ...string) string {
	var b strings.Builder
	b.WriteString(method + " " + path + " HTTP/1.1\r\nHost: mirror.test\r\n")
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("\r\n")
	return b.String()
}

// expectClosed reads from a connection and fails unless the server closed it without an HTTP response.
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err == nil {
		t.Fatalf("connection still open, read %q", buf[:n])
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("connection still open after 5 seconds")
	}
}

// expectRefused fails unless a new connection to the address is refused.
func expectRefused(t *testing.T, address string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err == nil {
		_ = c.Close()
		t.Fatalf("dial %s succeeded, want refused", address)
	}
}
