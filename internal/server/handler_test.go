// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"bufio"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHealthEndpoints(t *testing.T) {
	notReady := func() bool { return false }
	cases := []struct {
		name  string
		ready func() bool
		raw   string
		code  int
		body  string
	}{
		{"livez", nil, request("GET", "/livez"), http.StatusOK, "ok\n"},
		{"livez when not ready", notReady, request("GET", "/livez"), http.StatusOK, "ok\n"},
		{"readyz", nil, request("GET", "/readyz"), http.StatusOK, "ok\n"},
		{"readyz not ready", notReady, request("GET", "/readyz"), http.StatusServiceUnavailable, "not ready\n"},
		{"readyz with query", nil, request("GET", "/readyz?verbose=1"), http.StatusOK, "ok\n"},
		{"head", nil, request("HEAD", "/livez"), http.StatusOK, ""},
		{"post", nil, request("POST", "/livez", "Content-Length: 0"), http.StatusMethodNotAllowed, ""},
		{"trailing slash goes to the handler", nil, request("GET", "/livez/"), http.StatusTeapot, ""},
		{"other path goes to the handler", nil, request("GET", "/healthz"), http.StatusTeapot, ""},
	}
	teapot := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := startServer(t, plainConfig(), teapot, tc.ready)
			code, body, h := get(t, addr(t, s), tc.raw)
			if code != tc.code || body != tc.body {
				t.Fatalf("got %d %q, want %d %q", code, body, tc.code, tc.body)
			}
			if code == http.StatusTeapot {
				return
			}
			if h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("headers: %v", h)
			}
			if code == http.StatusMethodNotAllowed && h.Get("Allow") != "GET, HEAD" {
				t.Fatalf("Allow: %q", h.Get("Allow"))
			}
		})
	}
}

func TestHealthOffPassesToHandler(t *testing.T) {
	cfg := plainConfig()
	cfg.Health = false
	s := startServer(t, cfg, http.NotFoundHandler(), nil)
	for _, p := range []string{"/livez", "/readyz"} {
		if code, _, _ := get(t, addr(t, s), request("GET", p)); code != http.StatusNotFound {
			t.Fatalf("%s on a port without health endpoints: %d", p, code)
		}
	}
}

func TestHealthWhileNotServing(t *testing.T) {
	s := startServer(t, plainConfig(), echoHandler(), nil)
	address := addr(t, s)
	live, ready := dial(t, address), dial(t, address)
	waitAccepted(t, s, 2)
	if err := s.SetServing(false); err != nil {
		t.Fatal(err)
	}
	if resp := roundTrip(t, live, bufio.NewReader(live), request("GET", "/livez")); resp.StatusCode != http.StatusOK {
		t.Fatalf("/livez while not serving: %d", resp.StatusCode)
	}
	resp := roundTrip(t, ready, bufio.NewReader(ready), request("GET", "/readyz"))
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz while not serving: %d", resp.StatusCode)
	}
}

func TestBodyLimit(t *testing.T) {
	cfg := plainConfig()
	cfg.Limits.MaxBodyBytes = 10
	s := startServer(t, cfg, echoHandler(), nil)
	address := addr(t, s)
	cases := []struct {
		name string
		raw  string
		code int
	}{
		{"at the limit", request("POST", "/", "Content-Length: 10") + "0123456789", http.StatusOK},
		{"declared too large", request("POST", "/", "Content-Length: 11") + "0123456789x", http.StatusRequestEntityTooLarge},
		{"chunked too large", request("POST", "/", "Transfer-Encoding: chunked") + "b\r\n0123456789x\r\n0\r\n\r\n",
			http.StatusRequestEntityTooLarge},
		{"chunked small", request("POST", "/", "Transfer-Encoding: chunked") + "3\r\nabc\r\n0\r\n\r\n", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if code, body, _ := get(t, address, tc.raw); code != tc.code {
				t.Fatalf("got %d %q, want %d", code, body, tc.code)
			}
		})
	}
}

func TestHeaderLimit(t *testing.T) {
	cfg := plainConfig()
	cfg.Limits.MaxHeaderBytes = 1024
	s := startServer(t, cfg, echoHandler(), nil)
	// net/http allows 4096 bytes above MaxHeaderBytes for its read buffer.
	big := "X-Big: " + strings.Repeat("a", 1024+4096)
	code, _, _ := get(t, addr(t, s), request("GET", "/", big))
	if code != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("oversized header: %d", code)
	}
	if code, _, _ := get(t, addr(t, s), request("GET", "/", "X-Small: "+strings.Repeat("a", 512))); code != http.StatusOK {
		t.Fatalf("header under the limit: %d", code)
	}
}

func TestSlowHeaderIsCut(t *testing.T) {
	cfg := plainConfig()
	cfg.Limits.ReadHeaderTimeout = 200 * time.Millisecond
	s := startServer(t, cfg, echoHandler(), nil)
	c := dial(t, addr(t, s))
	if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: mirror.test\r\n")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	expectClosed(t, c)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("slow header held the connection for %v", d)
	}
}

func TestIdleTimeout(t *testing.T) {
	cfg := plainConfig()
	cfg.Limits.IdleTimeout = 200 * time.Millisecond
	s := startServer(t, cfg, echoHandler(), nil)
	c := dial(t, addr(t, s))
	br := bufio.NewReader(c)
	if resp := roundTrip(t, c, br, request("GET", "/")); resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d", resp.StatusCode)
	}
	expectClosed(t, c)
}

func TestForwardingHeadersRemoved(t *testing.T) {
	s := startServer(t, plainConfig(), echoHandler(), nil)
	_, body, _ := get(t, addr(t, s), request("GET", "/", "X-Forwarded-For: 203.0.113.7"))
	if body != "127.0.0.1 yes 0 " {
		t.Fatalf("a client wrote its own address: %q", body)
	}
}

func TestClientAddrWithoutServer(t *testing.T) {
	if _, ok := ClientAddr(context.Background()); ok {
		t.Fatal("ClientAddr found an address in an empty context")
	}
}

func TestClientAddrUnknownConnection(t *testing.T) {
	cfg, err := plainConfig().prepared()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, echoHandler(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.serving.Store(true)
	for _, src := range []ClientAddressSource{FromPeer, FromProxyProtocol} {
		c := cfg
		c.ClientAddress = src
		rec := httptest.NewRecorder()
		(&front{srv: s, cfg: &c, next: echoHandler()}).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("source %d without connection info: %d", src, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), connInfoKey{}, &connInfo{peer: loopback}))
	c := cfg
	c.ClientAddress = FromProxyProtocol
	(&front{srv: s, cfg: &c, next: echoHandler()}).ServeHTTP(rec, r)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no PROXY protocol header") {
		t.Fatalf("PROXY port without header info: %d %q", rec.Code, rec.Body.String())
	}
}

// TestNoDefaultRouter checks the gate rule of the architecture: no default router and no debug routes, on any port.
func TestNoDefaultRouter(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	banned := map[string]bool{"DefaultServeMux": true, "Handle": true, "HandleFunc": true, "ListenAndServe": true}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range file.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == "net/http/pprof" || p == "expvar" {
				t.Errorf("%s imports %s", f, p)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "http" && banned[sel.Sel.Name] {
					t.Errorf("%s uses http.%s", f, sel.Sel.Name)
				}
			}
			return true
		})
	}
	s := startServer(t, plainConfig(), http.NotFoundHandler(), nil)
	for _, p := range []string{"/debug/pprof/", "/debug/vars", "/debug/pprof/goroutine"} {
		if code, _, _ := get(t, addr(t, s), request("GET", p)); code != http.StatusNotFound {
			t.Errorf("%s: %d", p, code)
		}
	}
}
