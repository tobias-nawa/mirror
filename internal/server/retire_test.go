// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countingDial counts the TCP connections a client opens.
func countingDial(n *atomic.Int32) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		n.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
}

// An HTTP/2 connection that a proxy keeps busy must not keep the old trust rules after a reload removed the proxy:
// every response on the retired generation closes the connection.
func TestReloadEndsHTTP2ConnectionOfRemovedProxy(t *testing.T) {
	cert, pool := testCert(t)
	cfg := tlsConfig(cert)
	cfg.ClientAddress = FromForwardedFor
	cfg.TrustedProxies = trustLoopback
	started, release := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/block" {
			started <- struct{}{}
			<-release
		}
		a, _ := ClientAddr(r.Context())
		_, _ = io.WriteString(w, a.String())
	})
	s := startServer(t, cfg, h, nil)
	var dials atomic.Int32
	c := tlsClient(t, pool, 0, countingDial(&dials))
	do := func(path string) (string, error) {
		req, _ := http.NewRequest("GET", "https://"+addr(t, s)+path, nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		resp, err := c.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b), nil
	}
	blocked := make(chan string, 1)
	go func() {
		body, err := do("/block")
		if err != nil {
			body = err.Error()
		}
		blocked <- body
	}()
	<-started

	next := cfg
	next.Port = s.Addrs()[0].Port()
	next.TrustedProxies = trustOther
	if err := s.Reload(next); err != nil {
		t.Fatal(err)
	}
	trustedAfter := 0
	for range 5 {
		if body, err := do("/"); err == nil && body == "203.0.113.9" {
			trustedAfter++
		}
	}
	if trustedAfter > 1 {
		t.Fatalf("the removed proxy was trusted for %d requests after the reload (dials %d)", trustedAfter, dials.Load())
	}
	once.Do(func() { close(release) })
	if body := <-blocked; body != "203.0.113.9" {
		t.Fatalf("the request in progress during the reload got %q", body)
	}
}

// What a retired generation still holds is closed after its drain time.
func TestRetiredGenerationIsClosedAfterDrain(t *testing.T) {
	cfg := plainConfig()
	cfg.Limits.ReadTimeout = 300 * time.Millisecond
	cfg.Limits.WriteTimeout = 300 * time.Millisecond
	s := startServer(t, cfg, echoHandler(), nil)
	silent := dial(t, addr(t, s))
	waitAccepted(t, s, 1)
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	expectClosed(t, silent)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("retired connection closed after %v", d)
	}
}

// An idle HTTP/2 connection is closed by SetServing(false), so the client moves on to a refused dial and does not
// get 503 on the old connection.
func TestSetServingFalseClosesIdleHTTP2(t *testing.T) {
	cert, pool := testCert(t)
	cfg := tlsConfig(cert)
	cfg.Limits.IdleTimeout = 30 * time.Second
	s := startServer(t, cfg, echoHandler(), nil)
	a := addr(t, s)
	c := tlsClient(t, pool, 0, nil)
	resp, err := c.Get("https://" + a + "/")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("protocol %s, want HTTP/2", resp.Proto)
	}
	waitIdle(t)
	if err := s.SetServing(false); err != nil {
		t.Fatal(err)
	}
	resp, err = c.Get("https://" + a + "/")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("the idle HTTP/2 connection still answered %d", resp.StatusCode)
	}
}

// A scan from untrusted peers writes one log line per interval, with the number of refused connections.
func TestUntrustedRefusalsAreRateLimited(t *testing.T) {
	var logs logBuffer
	cfg := plainConfig()
	cfg.TLS, cfg.ClientAddress, cfg.TrustedProxies = TLSProxy, FromForwardedFor, trustOther
	s, err := New(cfg, echoHandler(), nil, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	refuse := func(n int) {
		for range n {
			expectClosed(t, dial(t, addr(t, s)))
		}
	}
	lines := func() int { return strings.Count(logs.String(), "not a trusted proxy") }
	refuse(5)
	if lines() != 1 || !strings.Contains(logs.String(), "refused=1") {
		t.Fatalf("after 5 refusals: %s", logs.String())
	}
	s.refusals.mu.Lock()
	s.refusals.last = s.refusals.last.Add(-refusalLogInterval)
	s.refusals.mu.Unlock()
	refuse(1)
	if lines() != 2 || !strings.Contains(logs.String(), "refused=5") {
		t.Fatalf("after the interval: %s", logs.String())
	}
}

// A PROXY header that trickles is cut by the handshake or header deadline, on TLS and plain ports.
func TestSlowProxyHeaderIsCut(t *testing.T) {
	cert, _ := testCert(t)
	for _, tlsOn := range []bool{false, true} {
		cfg := plainConfig()
		if tlsOn {
			cfg = tlsConfig(cert)
		}
		cfg.ClientAddress = FromProxyProtocol
		cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
		cfg.Limits.ReadHeaderTimeout = 300 * time.Millisecond
		s := startServer(t, cfg, echoHandler(), nil)
		c := dial(t, addr(t, s))
		start := time.Now()
		for _, b := range []byte("PROXY TCP4 203.0.113.7") {
			if _, err := c.Write([]byte{b}); err != nil {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		expectClosed(t, c)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("tls %v: slow PROXY header held the connection for %v", tlsOn, d)
		}
	}
}

// Concurrent clients while the serving state flips and the config reloads, for the race detector.
func TestConcurrentFlipsAndReloads(t *testing.T) {
	cfg := plainConfig()
	s := startServer(t, cfg, echoHandler(), nil)
	cfg.Port = s.Addrs()[0].Port()
	a := addr(t, s)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			tr := &http.Transport{}
			defer tr.CloseIdleConnections()
			cl := &http.Client{Timeout: 2 * time.Second, Transport: tr}
			for {
				select {
				case <-stop:
					return
				default:
				}
				if resp, err := cl.Get("http://" + a + "/"); err == nil {
					_, _ = io.ReadAll(resp.Body)
					_ = resp.Body.Close()
				}
			}
		})
	}
	for i := range 60 {
		if err := s.SetServing(i%2 == 1); err != nil {
			t.Error(err)
		}
		if i%3 == 0 {
			if err := s.Reload(cfg); err != nil {
				t.Error(err)
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
}
