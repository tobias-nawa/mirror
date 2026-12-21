// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	regHost   = "registry.example.com"
	authHost  = "auth.example.com"
	otherHost = "cdn.example.com"
)

// registry is a test registry on regHost with its token server on authHost and a file host on otherHost, all on
// one TLS server. The registry wants "Bearer <token>"; the token server hands out answer.
type registry struct {
	mu       sync.Mutex
	srv      *httptest.Server
	token    string // the token the registry accepts
	answer   string // the body of the token server
	status   int    // the status of the token server, 200 when zero
	realm    string // the realm of the challenge, the token server when empty
	asked    int    // requests to the token server
	authSeen map[string]string
	plain401 bool   // the registry answers 401 without a challenge
	scope    string // the scope of the challenge, the pull of lib/x when empty
}

func newRegistry(t *testing.T) *registry {
	t.Helper()
	r := &registry{token: "tok1", answer: `{"token":"tok1","expires_in":300}`, authSeen: map[string]string{}}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *registry) serve(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	host := strings.Split(req.Host, ":")[0]
	r.authSeen[host+req.URL.Path] = req.Header.Get("Authorization")
	switch {
	case host == authHost || req.URL.Path == "/token":
		r.asked++
		// The token server hands out a token for any scope, so only the client can refuse a wrong one.
		if req.URL.Query().Get("service") != "reg" {
			http.Error(w, "query", http.StatusBadRequest)
			return
		}
		if r.status != 0 {
			w.WriteHeader(r.status)
		}
		_, _ = io.WriteString(w, r.answer)
	case host == otherHost:
		_, _ = io.WriteString(w, "blob")
	case r.plain401:
		w.WriteHeader(http.StatusUnauthorized)
	case req.Header.Get("Authorization") != "Bearer "+r.token:
		realm := r.realm
		if realm == "" {
			realm = urlFor(r.srv, authHost, "/token")
		}
		scope := r.scope
		if scope == "" {
			scope = "repository:lib/x:pull"
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="reg",scope="`+scope+`"`)
		w.WriteHeader(http.StatusUnauthorized)
	case strings.HasSuffix(req.URL.Path, "/redirect"):
		http.Redirect(w, req, urlFor(r.srv, otherHost, "/blob"), http.StatusTemporaryRedirect)
	default:
		_, _ = io.WriteString(w, "ok")
	}
}

func (r *registry) set(f func(r *registry)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(r)
}

func (r *registry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.asked
}

func (r *registry) seen(key string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.authSeen[key]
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

// tokenClient returns a client for r with the token servers servers; the registry target holds a Basic credential.
func tokenClient(t *testing.T, r *registry, clk *clock, servers ...string) *Client {
	t.Helper()
	reg := targetFor(t, r.srv, regHost)
	cred, err := BasicCredential("user", "pw-"+strings.Repeat("x", 4))
	if err != nil {
		t.Fatal(err)
	}
	reg.Credential = cred
	opts := testOptions(reg, targetFor(t, r.srv, authHost), targetFor(t, r.srv, otherHost))
	opts.TokenServers = servers
	res := newResolver().add(regHost, addrs("127.0.0.1")).add(authHost, addrs("127.0.0.1")).
		add(otherHost, addrs("127.0.0.1"))
	return mustClient(t, opts, hooks{classify: loopbackAs(classPrivate), resolver: res, now: clk.now})
}

func TestTokenFlow(t *testing.T) {
	r := newRegistry(t)
	clk := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	c := tokenClient(t, r, clk, authHost)
	manifest := urlFor(r.srv, regHost, "/v2/lib/x/manifests/1")
	for i := range 2 {
		if status, body, err := get(c, manifest); err != nil || status != 200 || body != "ok" {
			t.Fatalf("get %d: %d %q %v", i, status, body, err)
		}
	}
	if r.count() != 1 {
		t.Errorf("the token server was asked %d times, want 1: the token is kept", r.count())
	}
	// The credential of the registry target goes to no other host, not to the token server either.
	if got := r.seen(authHost + "/token"); got != "" {
		t.Errorf("the token server got Authorization %q", got)
	}
	// After the token expires, the client asks again.
	clk.add(300 * time.Second)
	if _, _, err := get(c, manifest); err != nil || r.count() != 2 {
		t.Errorf("after expiry: %v, %d requests", err, r.count())
	}
	// A kept token that the registry no longer accepts is dropped, and a new one is asked for.
	r.set(func(r *registry) { r.token, r.answer = "tok2", `{"access_token":"tok2"}` })
	if status, _, err := get(c, manifest); err != nil || status != 200 || r.count() != 3 {
		t.Errorf("after a refused token: %d %v, %d requests", status, err, r.count())
	}
}

// TestTokenFlowHeadAndRedirect: HEAD takes the same way, and a redirect to another origin carries no token.
func TestTokenFlowHeadAndRedirect(t *testing.T) {
	r := newRegistry(t)
	c := tokenClient(t, r, &clock{t: time.Now()}, authHost)
	req, _ := http.NewRequest(http.MethodHead, urlFor(r.srv, regHost, "/v2/lib/x/manifests/1"), nil)
	if resp, err := c.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("HEAD: %v %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	if status, body, err := get(c, urlFor(r.srv, regHost, "/v2/lib/x/blobs/redirect")); err != nil || status != 200 ||
		body != "blob" {
		t.Fatalf("redirect: %d %q %v", status, body, err)
	}
	if got := r.seen(otherHost + "/blob"); got != "" {
		t.Errorf("the file host got Authorization %q", got)
	}
	if got := r.seen(regHost + "/v2/lib/x/blobs/redirect"); got != "Bearer tok1" {
		t.Errorf("the registry got Authorization %q, want the token in place of the target credential", got)
	}
}

func TestTokenFlowRefused(t *testing.T) {
	tests := []struct {
		name    string
		servers []string
		set     func(r *registry)
	}{
		{"realm on a host that is no token server", []string{otherHost}, nil},
		{"realm on a host that is no target", []string{authHost},
			func(r *registry) { r.realm = "https://elsewhere.example.com/token" }},
		{"realm over http", []string{authHost}, func(r *registry) { r.realm = "http://" + authHost + "/token" }},
		{"realm with user info", []string{authHost}, func(r *registry) { r.realm = "https://u@" + authHost + "/t" }},
		{"realm without a host", []string{authHost}, func(r *registry) { r.realm = "https:///t" }},
		{"realm that is no URL", []string{authHost}, func(r *registry) { r.realm = "https://a b/" }},
		{"token server error", []string{authHost}, func(r *registry) { r.status = http.StatusInternalServerError }},
		{"no JSON", []string{authHost}, func(r *registry) { r.answer = "<html>" }},
		{"no token", []string{authHost}, func(r *registry) { r.answer = `{"expires_in":60}` }},
		{"token that breaks the header", []string{authHost}, func(r *registry) { r.answer = `{"token":"a\r\nX: b"}` }},
		{"scope with push", []string{authHost}, func(r *registry) { r.scope = "repository:lib/x:pull,push" }},
		{"scope of another repository", []string{authHost}, func(r *registry) { r.scope = "repository:lib/y:pull" }},
		{"several scopes", []string{authHost},
			func(r *registry) { r.scope = "repository:lib/x:pull repository:lib/y:pull" }},
		{"token too long", []string{authHost},
			func(r *registry) { r.answer = `{"token":"` + strings.Repeat("a", maxTokenLen+1) + `"}` }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRegistry(t)
			if tt.set != nil {
				r.set(tt.set)
			}
			c := tokenClient(t, r, &clock{t: time.Now()}, tt.servers...)
			_, _, err := get(c, urlFor(r.srv, regHost, "/v2/lib/x/manifests/1"))
			if !errors.Is(err, ErrTokenServer) || !isRefused(err) {
				t.Fatalf("error %v, want a refusal for the token server", err)
			}
			if strings.Contains(err.Error(), "tok1") {
				t.Errorf("the error names the token: %v", err)
			}
		})
	}
}

func TestTokenFlowOff(t *testing.T) {
	r := newRegistry(t)
	// Without token servers a challenge is the answer as it is, also for a POST with them.
	for _, servers := range [][]string{nil, {authHost}} {
		c := tokenClient(t, r, &clock{t: time.Now()}, servers...)
		method := http.MethodGet
		if servers != nil {
			method = http.MethodPost
		}
		req, _ := http.NewRequest(method, urlFor(r.srv, regHost, "/v2/lib/x/manifests/1"), nil)
		resp, err := c.Do(req)
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s with %v: %v %v", method, servers, resp, err)
		}
		_ = resp.Body.Close()
	}
	if r.count() != 0 {
		t.Errorf("the token server was asked %d times", r.count())
	}
}

func TestTokenServersOption(t *testing.T) {
	opts := testOptions(Target{Scheme: "https", Host: "a.example"})
	opts.TokenServers = []string{"b.example"}
	if _, err := New(opts); err == nil || !strings.Contains(err.Error(), "token server") {
		t.Errorf("a token server that is no target: %v", err)
	}
}

func TestTokenCache(t *testing.T) {
	clk := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	c := &tokenCache{entries: map[string]tokenEntry{}, now: clk.now}
	cred, _ := BearerCredential("t")
	for i := range maxTokens {
		c.put(string(rune('a'+i%26))+strings.Repeat("x", i), cred, clk.now().Add(time.Duration(i+2)*time.Second))
	}
	c.put("expired", cred, clk.now())
	if len(c.entries) != maxTokens {
		t.Fatalf("%d entries", len(c.entries))
	}
	if _, ok := c.get("a"); ok {
		t.Error("the entry that expires first is still there")
	}
	clk.add(time.Second)
	c.put("new", cred, clk.now().Add(time.Hour))
	if _, ok := c.get("expired"); ok || len(c.entries) != maxTokens {
		t.Errorf("an expired entry is kept, or the cache holds %d", len(c.entries))
	}
	if _, ok := c.get("new"); !ok {
		t.Error("the new entry is missing")
	}
}

func TestTokenLifeAndKey(t *testing.T) {
	for in, want := range map[int64]time.Duration{0: defaultTokenLife, -5: defaultTokenLife, 300: 300 * time.Second,
		1 << 40: maxTokenLife} {
		if got := tokenLife(in); got != want {
			t.Errorf("tokenLife(%d) = %v", in, got)
		}
	}
	for path, want := range map[string]string{
		"/v2/lib/x/manifests/1":          "lib/x",
		"/v2/a/blobs/b/blobs/sha256:1":   "a/blobs/b",
		"/v2/lib/x/tags/list":            "lib/x",
		"/v2/":                           "",
		"/v2/manifests/1":                "",
		"/simple/":                       "",
		"/v2/lib/x/referrers/sha256:abc": "lib/x",
	} {
		if got := repositoryOf(path); got != want {
			t.Errorf("repositoryOf(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestTokenFlowEdges(t *testing.T) {
	r := newRegistry(t)
	c := tokenClient(t, r, &clock{t: time.Now()}, authHost)
	for _, repo := range []string{"x\x80", strings.Repeat("a", maxTokenParam)} {
		ch := bearerChallenge{realm: "https://" + authHost + "/t", scope: "repository:" + repo + ":pull"}
		if _, err := c.realmURL(ch, repo); !errors.Is(err, ErrTokenServer) {
			t.Errorf("repository %.20q: %v", repo, err)
		}
	}
	// A request outside a repository gets no token, with or without a scope.
	for _, scope := range []string{"", "registry:catalog:*"} {
		ch := bearerChallenge{realm: urlFor(r.srv, authHost, "/t") + "?scope=registry:catalog:*", scope: scope}
		if _, err := c.realmURL(ch, ""); !errors.Is(err, ErrTokenServer) {
			t.Errorf("scope %q without a repository: %v", scope, err)
		}
	}
	// A scope or service in the query of the realm does not reach the token server.
	ch := bearerChallenge{realm: urlFor(r.srv, authHost, "/t") + "?scope=registry:catalog:*&service=evil&x=1",
		scope: "repository:lib/x:pull"}
	u, err := c.realmURL(ch, "lib/x")
	if err != nil {
		t.Fatal(err)
	}
	if q := u.Query(); len(q["scope"]) != 1 || q.Get("scope") != "repository:lib/x:pull" || q.Has("service") ||
		q.Get("x") != "1" {
		t.Errorf("realm query: %v", u)
	}
	// A 401 without a Bearer challenge is the answer.
	req, _ := http.NewRequest(http.MethodGet, urlFor(r.srv, regHost, "/v2/lib/x/manifests/1"), nil)
	r.set(func(r *registry) { r.plain401 = true })
	if resp, err := c.Do(req); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("plain 401: %v %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	// A URL without a valid origin is refused as without token servers.
	req.URL.Host = ""
	if _, err := c.Do(req); !isRefused(err) {
		t.Errorf("no host: %v", err)
	}
}

// TestTokenServerOnUpstreamHost: a token server on the host of the upstream gets no credential of the upstream:
// the config names none for it (docs/concepts/14-oci-images.md).
func TestTokenServerOnUpstreamHost(t *testing.T) {
	r := newRegistry(t)
	r.set(func(r *registry) { r.realm = urlFor(r.srv, regHost, "/token") })
	c := tokenClient(t, r, &clock{t: time.Now()}, regHost)
	if status, _, err := get(c, urlFor(r.srv, regHost, "/v2/lib/x/manifests/1")); err != nil || status != 200 {
		t.Fatalf("get: %d %v", status, err)
	}
	if got := r.seen(regHost + "/token"); got != "" {
		t.Errorf("the token server on the upstream host got Authorization %q", got)
	}
	if got := r.seen(regHost + "/v2/lib/x/manifests/1"); got != "Bearer tok1" {
		t.Errorf("the registry got Authorization %q", got)
	}
}
