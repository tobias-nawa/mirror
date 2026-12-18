// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// chainHandler redirects /hop/n to /hop/n-1 and answers /hop/0 with "end".
func chainHandler(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/hop/"))
	if err != nil || n <= 0 {
		_, _ = w.Write([]byte("end"))
		return
	}
	http.Redirect(w, r, "/hop/"+strconv.Itoa(n-1), http.StatusFound)
}

func TestRedirectLimit(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(chainHandler))
	defer srv.Close()
	cases := []struct {
		hops, limit int
		ok          bool
	}{
		{0, 0, true},
		{1, 0, false},
		{3, 3, true},
		{4, 3, false},
		{10, 10, true},
	}
	for _, tc := range cases {
		t.Run(strconv.Itoa(tc.hops)+" hops, limit "+strconv.Itoa(tc.limit), func(t *testing.T) {
			opts := testOptions(targetFor(t, srv, "127.0.0.1"))
			opts.MaxRedirects = tc.limit
			c := mustClient(t, opts, hooks{classify: loopbackAs(classPrivate)})
			_, body, err := get(c, srv.URL+"/hop/"+strconv.Itoa(tc.hops))
			if tc.ok && (err != nil || body != "end") {
				t.Fatalf("got %q %v", body, err)
			}
			if !tc.ok && !isRefused(err) {
				t.Fatalf("want a refusal, got %v", err)
			}
		})
	}
}

// redirectTo answers every request with a redirect to location.
func redirectTo(location string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, location, http.StatusFound)
	}
}

func TestRedirectRefused(t *testing.T) {
	plain := httptest.NewServer(okHandler("plain"))
	defer plain.Close()
	end := httptest.NewTLSServer(okHandler("end"))
	defer end.Close()
	res := newResolver().
		add("a.example.com", addrs("127.0.0.1")).
		add("b.example.com", addrs("127.0.0.1")).
		add("plain.example.com", addrs("127.0.0.1")).
		add("public.example.com", addrs("127.0.0.1"))
	cases := []struct {
		name     string
		location string
	}{
		{"host not a target", urlFor(end, "c.example.com", "/")},
		{"subdomain of a target", urlFor(end, "x.b.example.com", "/")},
		{"downgrade to plain HTTP", urlFor(plain, "plain.example.com", "/")},
		{"user info", strings.Replace(urlFor(end, "b.example.com", "/"), "//", "//u:p@", 1)},
		{"loopback address literal", "https://127.0.0.1:1/"},
		{"metadata address", "https://169.254.169.254/latest/meta-data/"},
		{"private address of a public target", urlFor(end, "public.example.com", "/")},
		{"other scheme", "ftp://b.example.com/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := httptest.NewTLSServer(redirectTo(tc.location))
			defer start.Close()
			public := targetFor(t, end, "public.example.com")
			public.PrivateHost, public.RootCAs = false, nil
			c := mustClient(t, testOptions(
				targetFor(t, start, "a.example.com"),
				targetFor(t, end, "b.example.com"),
				targetFor(t, plain, "plain.example.com"),
				public,
			), hooks{classify: loopbackAs(classPrivate), resolver: res})
			_, _, err := get(c, urlFor(start, "a.example.com", "/"))
			if !isRefused(err) {
				t.Fatalf("want a refusal, got %v", err)
			}
		})
	}
}

func TestRedirectToOtherTarget(t *testing.T) {
	end := httptest.NewTLSServer(okHandler("end"))
	defer end.Close()
	start := httptest.NewTLSServer(redirectTo(urlFor(end, "b.example.com", "/file")))
	defer start.Close()
	res := newResolver().add("a.example.com", addrs("127.0.0.1")).add("b.example.com", addrs("127.0.0.1"))
	c := mustClient(t, testOptions(targetFor(t, start, "a.example.com"), targetFor(t, end, "b.example.com")),
		hooks{classify: loopbackAs(classPrivate), resolver: res})
	if _, body, err := get(c, urlFor(start, "a.example.com", "/")); err != nil || body != "end" {
		t.Fatalf("got %q %v", body, err)
	}
}

// authRecorder records the Authorization header of every request per path.
type authRecorder struct {
	mu   sync.Mutex
	seen map[string]string
}

func (a *authRecorder) record(r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.seen == nil {
		a.seen = map[string]string{}
	}
	a.seen[r.Host+r.URL.Path] = r.Header.Get("Authorization") + "|" + r.Header.Get("Cookie")
}

func (a *authRecorder) get(key string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.seen[key]
}

func TestCredentialStaysWithItsOrigin(t *testing.T) {
	rec := &authRecorder{}
	var startURL string
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.URL.Path == "/back" {
			http.Redirect(w, r, startURL+"/end", http.StatusFound)
		}
	}))
	defer other.Close()
	start := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.URL.Path == "/" {
			http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
		}
	}))
	defer start.Close()
	startURL = strings.TrimSuffix(urlFor(start, "example.com", "/"), "/")
	cred, err := BearerCredential("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	startTarget := targetFor(t, start, "example.com")
	startTarget.Credential = cred
	res := newResolver().add("example.com", addrs("127.0.0.1")).add("cdn.example.com", addrs("127.0.0.1"))
	c := mustClient(t, testOptions(startTarget,
		targetFor(t, other, "cdn.example.com"),
		targetFor(t, other, "example.com"),
	), hooks{classify: loopbackAs(classPrivate), resolver: res})

	cases := []struct{ name, to, otherKey string }{
		{"subdomain", urlFor(other, "cdn.example.com", "/blob"), "cdn.example.com"},
		{"same host, other port", urlFor(other, "example.com", "/blob"), "example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, startURL+"/?to="+tc.to, nil)
			req.Header.Set("Cookie", "session=1")
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if got := rec.get(strings.TrimPrefix(startURL, "https://") + "/"); got != "Bearer s3cret|session=1" {
				t.Errorf("start got %q", got)
			}
			key := tc.otherKey + ":" + strings.Split(strings.TrimPrefix(other.URL, "https://"), ":")[1] + "/blob"
			if got := rec.get(key); got != "|" {
				t.Errorf("other origin got %q", got)
			}
		})
	}
	t.Run("back to the origin of the credential", func(t *testing.T) {
		resp, err := c.Get(context.Background(), startURL+"/?to="+urlFor(other, "cdn.example.com", "/back"))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got := rec.get(strings.TrimPrefix(startURL, "https://") + "/end"); got != "Bearer s3cret|" {
			t.Errorf("origin of the credential got %q", got)
		}
	})
}

func TestBasicCredentialSent(t *testing.T) {
	rec := &authRecorder{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { rec.record(r) }))
	defer srv.Close()
	cred, err := BasicCredential("reader", "pw")
	if err != nil {
		t.Fatal(err)
	}
	tg := targetFor(t, srv, "127.0.0.1")
	tg.Credential = cred
	c := mustClient(t, testOptions(tg), hooks{classify: loopbackAs(classPrivate)})
	if _, _, err := get(c, srv.URL+"/p"); err != nil {
		t.Fatal(err)
	}
	if got := rec.get(strings.TrimPrefix(srv.URL, "https://") + "/p"); got != "Basic cmVhZGVyOnB3|" {
		t.Fatalf("got %q", got)
	}
}
