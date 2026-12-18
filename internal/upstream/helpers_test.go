// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"
)

// The test servers listen on 127.0.0.1. Their certificate (net/http/internal/testcert) is valid for 127.0.0.1,
// ::1, example.com, and *.example.com, so the tests name hosts under example.com and resolve them with
// fakeResolver.

var loopback = netip.MustParseAddr("127.0.0.1")

func testOptions(targets ...Target) Options {
	return Options{
		Targets:               targets,
		MaxBytes:              1 << 20,
		DialTimeout:           2 * time.Second,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 2 * time.Second,
		RequestTimeout:        5 * time.Second,
		MaxRedirects:          3,
	}
}

// loopbackAs returns an address check that puts 127.0.0.1 in class c and every other address where the real
// check puts it.
func loopbackAs(c addrClass) func(netip.Addr) (addrClass, string) {
	return func(a netip.Addr) (addrClass, string) {
		if a.Unmap() == loopback {
			return c, "loopback in a test"
		}
		return classify(a)
	}
}

// fakeResolver answers from a table. Each host has a list of answers; the n-th lookup gets the n-th answer, and
// the last answer repeats. A host without an entry is not found.
type fakeResolver struct {
	mu      sync.Mutex
	answers map[string][][]netip.Addr
	calls   map[string]int
	block   bool
}

func newResolver() *fakeResolver {
	return &fakeResolver{answers: map[string][][]netip.Addr{}, calls: map[string]int{}}
}

func (r *fakeResolver) add(host string, answers ...[]netip.Addr) *fakeResolver {
	r.answers[host] = answers
	return r
}

func (r *fakeResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	n := r.calls[host]
	r.calls[host]++
	list, ok := r.answers[host]
	block := r.block
	r.mu.Unlock()
	if block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if !ok {
		return nil, errors.New("no such host")
	}
	if n >= len(list) {
		n = len(list) - 1
	}
	return list[n], nil
}

func (r *fakeResolver) count(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

func addrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i, x := range s {
		out[i] = netip.MustParseAddr(x)
	}
	return out
}

// targetFor returns a target for host at the port of srv, with the scheme of srv. A TLS server's certificate is
// trusted through RootCAs, which needs the private-host permission.
func targetFor(t *testing.T, srv *httptest.Server, host string) Target {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	tg := Target{Scheme: u.Scheme, Host: host, Port: uint16(port), PrivateHost: true}
	if u.Scheme == "https" {
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		tg.RootCAs = pool
	} else {
		tg.PlainHTTP = true
	}
	return tg
}

// urlFor returns the URL of path on host at the port of srv.
func urlFor(srv *httptest.Server, host, path string) string {
	u, _ := url.Parse(srv.URL)
	u.Host = host + ":" + u.Port()
	u.Path = path
	return u.String()
}

func mustClient(t *testing.T, opts Options, h hooks) *Client {
	t.Helper()
	c, err := newClient(opts, h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

// get fetches rawURL and returns the status and body.
func get(c *Client, rawURL string) (int, string, error) {
	resp, err := c.Get(context.Background(), rawURL)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

func isRefused(err error) bool {
	var re *RefusedError
	return errors.As(err, &re)
}

func okHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}
}
