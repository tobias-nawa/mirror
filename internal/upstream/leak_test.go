// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// recorder keeps the headers and the body of every request a server got.
type recorder struct {
	mu   sync.Mutex
	hdrs []http.Header
	body []string
}

func (s *recorder) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.hdrs = append(s.hdrs, r.Header.Clone())
		s.body = append(s.body, string(b))
		s.mu.Unlock()
		next(w, r)
	}
}

func (s *recorder) last() (http.Header, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hdrs) == 0 {
		return nil, "", false
	}
	return s.hdrs[len(s.hdrs)-1], s.body[len(s.body)-1], true
}

// leakSetup starts a.example.com, which redirects with the status and location from the query, and
// b.example.com, which records what reaches it. Both are targets; a has credA.
type leakSetup struct {
	c          *Client
	a, b       *httptest.Server
	recA, recB recorder
}

func newLeakSetup(t *testing.T, credA Credential) *leakSetup {
	t.Helper()
	s := &leakSetup{}
	s.a = httptest.NewTLSServer(s.recA.wrap(func(w http.ResponseWriter, r *http.Request) {
		if to := r.URL.Query().Get("to"); to != "" {
			code := http.StatusFound
			if r.URL.Query().Get("code") == "307" {
				code = http.StatusTemporaryRedirect
			}
			http.Redirect(w, r, to, code)
		}
	}))
	s.b = httptest.NewTLSServer(s.recB.wrap(okHandler("b")))
	t.Cleanup(s.a.Close)
	t.Cleanup(s.b.Close)
	res := newResolver().add("a.example.com", addrs("127.0.0.1")).add("b.example.com", addrs("127.0.0.1"))
	ta := targetFor(t, s.a, "a.example.com")
	ta.Credential = credA
	s.c = mustClient(t, testOptions(ta, targetFor(t, s.b, "b.example.com")),
		hooks{classify: loopbackAs(classPrivate), resolver: res})
	return s
}

// aURL returns a URL on a that redirects to location with code.
func (s *leakSetup) aURL(path, code, location string) string {
	u := urlFor(s.a, "a.example.com", path)
	if location == "" {
		return u
	}
	return u + "?code=" + code + "&to=" + location
}

func TestCrossOriginRedirectWithBody(t *testing.T) {
	cases := []struct {
		name, method, code string
		body               string
		sameOrigin, ok     bool
	}{
		{"307 POST with body", http.MethodPost, "307", "client_secret=s3cret", false, false},
		{"307 PUT without body", http.MethodPut, "307", "", false, false},
		{"307 GET", http.MethodGet, "307", "", false, true},
		{"302 POST becomes GET", http.MethodPost, "302", "client_secret=s3cret", false, true},
		{"307 POST to the same origin", http.MethodPost, "307", "client_secret=s3cret", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newLeakSetup(t, Credential{})
			to := urlFor(s.b, "b.example.com", "/token")
			if tc.sameOrigin {
				to = s.aURL("/token", "", "")
			}
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, _ := http.NewRequestWithContext(context.Background(), tc.method, s.aURL("/", tc.code, to), body)
			resp, err := s.c.Do(req)
			if tc.ok != (err == nil) {
				t.Fatalf("got %v, want ok=%v", err, tc.ok)
			}
			if err == nil {
				_ = resp.Body.Close()
			} else if !isRefused(err) {
				t.Fatalf("want a refusal, got %v", err)
			}
			if _, got, seen := s.recB.last(); seen && strings.Contains(got, "s3cret") {
				t.Fatalf("the body reached the other origin: %q", got)
			}
		})
	}
}

func TestCrossOriginHeaders(t *testing.T) {
	cases := []struct {
		name       string
		sameOrigin bool
	}{
		{"other origin", false},
		{"same origin", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newLeakSetup(t, Credential{})
			rec, to := &s.recB, urlFor(s.b, "b.example.com", "/x")
			if tc.sameOrigin {
				rec, to = &s.recA, s.aURL("/x", "", "")
			}
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet,
				s.aURL("/file", "302", to)+"&token=s3cret", nil)
			for _, h := range []string{"X-Api-Key", "Accept", "Range", "If-None-Match", "If-Modified-Since"} {
				req.Header.Set(h, "v-"+h)
			}
			req.Header.Set("User-Agent", "mirror-test")
			resp, err := s.c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			got, _, _ := rec.last()
			if ref := got.Get("Referer"); ref != "" {
				t.Errorf("Referer sent: %q", ref)
			}
			if (got.Get("X-Api-Key") != "") != tc.sameOrigin {
				t.Errorf("X-Api-Key: %q", got.Get("X-Api-Key"))
			}
			for _, h := range []string{"Accept", "Range", "If-None-Match", "If-Modified-Since"} {
				if got.Get(h) != "v-"+h {
					t.Errorf("%s dropped: %q", h, got.Get(h))
				}
			}
			if got.Get("User-Agent") != "mirror-test" {
				t.Errorf("User-Agent dropped: %q", got.Get("User-Agent"))
			}
		})
	}
}

func TestResponseRequestHasNoCredential(t *testing.T) {
	cred, err := BearerCredential("TOPSECRET")
	if err != nil {
		t.Fatal(err)
	}
	s := newLeakSetup(t, cred)
	t.Run("no redirect", func(t *testing.T) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, s.aURL("/", "", ""), nil)
		resp, err := s.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.Request != req {
			t.Fatal("resp.Request is not the request of the caller")
		}
		if h, _, _ := s.recA.last(); h.Get("Authorization") != "Bearer TOPSECRET" {
			t.Fatal("the credential was not sent")
		}
	})
	t.Run("redirect chain", func(t *testing.T) {
		// a (credential) -> a (credential) -> b: every request in the chain is checked.
		inner := s.aURL("/hop", "302", urlFor(s.b, "b.example.com", "/end"))
		resp, err := s.c.Get(context.Background(), s.aURL("/", "302", strings.ReplaceAll(inner, "&", "%26")))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		n := 0
		for r := resp.Request; r != nil; r = responseRequest(r.Response) {
			if r.Header.Get("Authorization") != "" {
				t.Fatalf("request %d of the chain holds the credential", n)
			}
			n++
		}
		if n != 3 {
			t.Fatalf("chain of %d requests, want 3", n)
		}
	})
}

func responseRequest(resp *http.Response) *http.Request {
	if resp == nil {
		return nil
	}
	return resp.Request
}
