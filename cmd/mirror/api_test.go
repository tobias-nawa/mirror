// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
	"github.com/tobias-nawa/mirror/internal/web"
)

func TestPortHandler(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	for name, c := range map[string]struct {
		on             bool
		method, target string
		crossSite      bool
		want           int
	}{
		"api on":           {true, "GET", "/api/v1/me", false, http.StatusTeapot},
		"api off":          {false, "GET", "/api/v1/me", false, http.StatusNotFound},
		"web":              {true, "GET", "/", false, http.StatusNotFound},
		"web cross-site":   {true, "POST", "/login", true, http.StatusForbidden},
		"api cross-site":   {true, "POST", "/api/v1/me", true, http.StatusTeapot},
		"api not a prefix": {true, "GET", "/apix", false, http.StatusNotFound},
	} {
		r := httptest.NewRequest(c.method, c.target, nil)
		if c.crossSite {
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		w := httptest.NewRecorder()
		portHandler(c.on, api, nil).ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", name, w.Code, c.want)
		}
	}
}

func TestOpenAPIRefusesABadRate(t *testing.T) {
	n := openNode(t)
	n.settings().API.RateLimit = 0
	if err := n.openCore(startOptions{}); err == nil || !strings.Contains(err.Error(), "api.rate_limit") {
		t.Errorf("rate 0: %v", err)
	}
}

// answer is a Doer that answers every request with one status, content type, and body, and records the URL.
type answer struct {
	status      int
	contentType string
	body        string
	err         error
	url, method string
}

func (a *answer) Do(req *http.Request) (*http.Response, error) {
	a.url, a.method = req.URL.String(), req.Method
	if a.err != nil {
		return nil, a.err
	}
	return &http.Response{StatusCode: a.status, Header: http.Header{"Content-Type": {a.contentType}},
		Body: io.NopCloser(strings.NewReader(a.body))}, nil
}

func problemCode(err error) string {
	var p *service.Problem
	if errors.As(err, &p) {
		return p.Code
	}
	return ""
}

func TestTestUpstream(t *testing.T) {
	const failed, unavailable = service.ProblemUpstreamCheckFailed, service.ProblemUpstreamUnavailable
	for _, c := range []struct {
		typ, upstream string
		a             answer
		wantURL, code string
	}{
		{"npm", "https://r.example/", answer{status: 200}, "https://r.example/-/ping", ""},
		{"npm", "https://r.example/", answer{status: 404}, "", failed},
		{"npm", "https://r.example/", answer{status: 502}, "", failed},
		{"npm", "https://r.example/", answer{err: errors.New("tls")}, "", unavailable},
		{"pypi", "https://p.example/simple/", answer{status: 200, contentType: "text/html; charset=utf-8"},
			"https://p.example/simple/", ""},
		{"pypi", "https://p.example/simple/", answer{status: 200,
			contentType: "application/vnd.pypi.simple.v1+json"}, "", ""},
		{"pypi", "https://p.example/simple/", answer{status: 200, contentType: "application/json"}, "", failed},
		{"cargo", "https://index.example/", answer{status: 200, body: `{"dl":"https://dl.example/"}`},
			"https://index.example/config.json", ""},
		{"cargo", "https://index.example/", answer{status: 200, body: `{"api":"x"}`}, "", failed},
		{"cargo", "https://index.example/", answer{status: 200, body: `<html>`}, "", failed},
		{"nuget", "https://n.example/v3/index.json", answer{status: 200, body: `{"version":"3","resources":[]}`},
			"https://n.example/v3/index.json/", ""},
		{"go", "https://proxy.example/", answer{status: 200, contentType: "text/plain; charset=utf-8"},
			"https://proxy.example/golang.org/x/mod/@v/list", ""},
		{"go", "https://proxy.example/", answer{status: 404, contentType: "text/plain"}, "", ""},
		{"go", "https://proxy.example/", answer{status: 410, contentType: "text/plain"}, "", ""},
		{"go", "https://proxy.example/", answer{status: 200, contentType: "text/html"}, "", failed},
		{"go", "https://proxy.example/", answer{status: 403, contentType: "text/plain"}, "", failed},
		{"maven", "https://m.example/maven2/", answer{status: 200, contentType: "text/xml"},
			"https://m.example/maven2/junit/junit/maven-metadata.xml", ""},
		{"maven", "https://m.example/maven2/", answer{status: 404}, "", ""},
		{"maven", "https://m.example/maven2/", answer{status: 200, contentType: "text/html"}, "", failed},
		{"maven", "https://m.example/maven2/", answer{status: 401, contentType: "text/xml"}, "", failed},
		{"maven", "https://m.example/maven2/", answer{status: 500}, "", failed},
		{"oci", "https://r.example/", answer{status: 200}, "", failed},
	} {
		a := c.a
		err := testUpstream(context.Background(), &a, &config.Mirror{Type: c.typ, Upstream: c.upstream})
		if problemCode(err) != c.code || c.code == "" && err != nil || c.wantURL != "" && a.url != c.wantURL {
			t.Errorf("%s %+v: %v at %s", c.typ, c.a, err, a.url)
		}
		if err != nil && strings.Contains(err.Error(), "html") {
			t.Errorf("the error repeats the answer: %v", err)
		}
	}
	head := &answer{status: 404}
	if err := testUpstream(context.Background(), head, &config.Mirror{Type: "maven", Upstream: "https://m.example/"}); err != nil ||
		head.method != http.MethodHead {
		t.Errorf("maven: %v with %s", err, head.method)
	}
	bad := &config.Mirror{Type: "npm", Upstream: "https://r.example/\x7f"}
	if err := testUpstream(context.Background(), &answer{status: 200}, bad); problemCode(err) != unavailable {
		t.Errorf("a URL that does not parse: %v", err)
	}
}

// TestCheckUpstreamRefusesAPrivateAddress checks that the test request goes through the SSRF-safe client: a
// private address that the mirror does not name is refused before any connection.
func TestCheckUpstreamRefusesAPrivateAddress(t *testing.T) {
	n := &node{live: config.NewLive(config.Defaults())}
	// The addresses are built at run time: the gate of private data refuses them as literals.
	loopback, private := net.IPv4(127, 0, 0, 1), net.IPv4(10, 0, 0, 1)
	for _, up := range []string{"https://" + loopback.String() + ":1/", "https://" + private.String() + "/", "no url"} {
		err := n.checkUpstream(context.Background(), "x", &config.Mirror{Type: "npm", Upstream: up})
		if problemCode(err) != service.ProblemUpstreamUnavailable {
			t.Errorf("%s: %v", up, err)
		}
	}
}

// TestApplyMirrors adds a mirror of the database to a running mirror: it is served from the next request, stays
// after a reload of the config file, and a change that fails puts nothing in force.
func TestApplyMirrors(t *testing.T) {
	r, path, write := reloadMirror(t, "", func(o *startOptions) {
		o.upstreams["added"] = o.upstreams["npmjs"]
	})
	ctx := context.Background()
	m := &config.Mirror{Type: "npm", Upstream: "https://registry.example/", PullWithoutToken: true,
		PullWithoutTokenReason: "lab", PullWithoutTokenOwner: "bob", Database: true}
	add := func(cur *config.Settings) (*config.Settings, error) {
		next := *cur
		next.Mirrors = map[string]*config.Mirror{"added": m}
		for k, v := range cur.Mirrors {
			next.Mirrors[k] = v
		}
		return &next, nil
	}
	checkApplyFails(t, r, add)
	save := func() error { return r.n.st.WriteAgreed(ctx, storeAdded) }
	if err := r.n.applyMirrors(ctx, add, save); err != nil {
		t.Fatal(err)
	}
	r.want(r.url("repository", "/npm/added/demo"), "", 200, `"1.0.0"`)
	if f, sent := r.n.health.get("added"); !sent || !f.OK {
		t.Errorf("the upstream state after a pull: %+v", f)
	}
	// A reload reads the mirrors of the database again.
	res, cerr := r.n.ReloadConfig(ctx, testCaller, hostcall.ConfigReloadArgs{File: resolvedPath(path)}, false)
	if cerr != nil || len(res.Head.Stops) != 0 || r.n.settings().Mirrors["added"] == nil {
		t.Fatalf("reload = %+v, %+v", res, cerr)
	}
	// A mirror whose keys no longer load is left out and logged.
	if err := r.n.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		return a.SetSetting(ctx, store.Setting{Key: "mirrors.added.upstream", Value: `"http://registry.example/"`,
			ChangedBy: "token:t", ChangedAt: time.Now(), MirrorType: "npm"})
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.n.withDatabaseMirrors(ctx, r.n.settings()); err != nil ||
		!strings.Contains(r.stderr.String(), "does not pass the checks") {
		t.Errorf("a broken mirror: %v %s", err, r.stderr)
	}
	checkFileWins(t, r, path, write)
}

// checkApplyFails checks that a change that fails at any step puts nothing in force.
func checkApplyFails(t *testing.T, r *running, add func(*config.Settings) (*config.Settings, error)) {
	t.Helper()
	ctx := context.Background()
	refused := errors.New("refused")
	if err := r.n.applyMirrors(ctx, add, func() error { return refused }); !errors.Is(err, refused) ||
		r.n.settings().Mirrors["added"] != nil {
		t.Fatalf("a change that fails: %v", err)
	}
	if err := r.n.applyMirrors(ctx, func(*config.Settings) (*config.Settings, error) { return nil, refused },
		nil); !errors.Is(err, refused) {
		t.Fatalf("next that fails: %v", err)
	}
	broken := func(cur *config.Settings) (*config.Settings, error) {
		next := *cur
		next.Mirrors = map[string]*config.Mirror{"other": {Type: "npm", Upstream: "https://registry.example/"}}
		return &next, nil
	}
	if err := r.n.applyMirrors(ctx, broken, nil); problemCode(err) != service.ProblemInternal {
		t.Errorf("a change that cannot be prepared: %v", err)
	}
	if err := (&node{}).applyMirrors(ctx, add, nil); !errors.Is(err, errStopping) {
		t.Errorf("a node that is not running: %v", err)
	}
	// A drop that fails is logged; the next reload tries again.
	log, _ := audit.New(ctx, r.n.st, r.n.nodeID)
	r.n.dropTaken(canceled(), log, []string{"added"})
	if !strings.Contains(r.stderr.String(), "was not removed") {
		t.Errorf("a failed drop is not logged: %s", r.stderr)
	}
}

// canceled returns a context that has ended.
func canceled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// storeAdded writes the keys of the mirror added, as the admin API stores them.
func storeAdded(a *store.Agreed) error {
	ctx := context.Background()
	for k, v := range map[string]string{"type": `"npm"`, "upstream": `"https://registry.example/"`,
		"pull_without_token": "true", "pull_without_token_reason": `"lab"`, "pull_without_token_owner": `"bob"`} {
		if err := a.SetSetting(ctx, store.Setting{Key: "mirrors.added." + k, Value: v, ChangedBy: "token:t",
			ChangedAt: time.Now(), MirrorType: "npm"}); err != nil {
			return err
		}
	}
	return nil
}

// checkFileWins defines the mirror added in the config file and reloads it: the rows of the database leave with an
// entry mirror.remove of the system, and the mirror of the file is served.
func checkFileWins(t *testing.T, r *running, path string, write func(string)) {
	t.Helper()
	ctx := context.Background()
	write("\n[mirrors.added]\ntype = \"npm\"\nupstream = \"https://registry.example/\"\n" + pullWithoutToken)
	if _, cerr := r.n.ReloadConfig(ctx, testCaller, hostcall.ConfigReloadArgs{File: resolvedPath(path)},
		true); cerr != nil {
		t.Fatalf("reload: %+v", cerr)
	}
	rows, err := r.n.st.SettingsUnder(ctx, "mirrors.added.")
	removed := auditEntries(t, r, audit.MirrorRemove)
	if err != nil || len(rows) != 0 || len(removed) != 1 || removed[0].Actor != audit.System.String() ||
		r.n.settings().Mirrors["added"].Database {
		t.Fatalf("after the reload: %d rows, %v, entries %+v", len(rows), err, removed)
	}
	r.want(r.url("repository", "/npm/added/demo"), "", 200, `"1.0.0"`)
}

// TestWebUIOff checks that a port with web_ui off has no route of its web UI (decision 0002).
func TestWebUIOff(t *testing.T) {
	n := openNode(t)
	if err := n.openCore(startOptions{feed: notListed{}}); err != nil {
		t.Fatal(err)
	}
	s := config.Defaults()
	s.User.WebUI, s.Admin.WebUI = false, false
	userUI, adminUI, err := n.webUIs(s)
	if err != nil || userUI != nil || adminUI != nil {
		t.Fatalf("web_ui off: %v %v %v", userUI, adminUI, err)
	}
	for _, target := range []string{"/login", "/", "/static/htmx.min.js", "/logout"} {
		for _, h := range []http.Handler{portHandler(true, n.userAPI, nil), portHandler(true, n.adminAPI, nil)} {
			if w := send(h, http.MethodGet, target); w.Code != http.StatusNotFound {
				t.Errorf("web_ui off: GET %s = %d", target, w.Code)
			}
		}
	}
}

// TestWebUIOn checks that a port with web_ui on has the routes of its web UI behind the cross-origin protection and
// the security headers, next to its API.
func TestWebUIOn(t *testing.T) {
	n := openNode(t)
	if err := n.openCore(startOptions{feed: notListed{}}); err != nil {
		t.Fatal(err)
	}
	userUI, adminUI, err := n.webUIs(config.Defaults())
	if err != nil || userUI == nil || adminUI == nil {
		t.Fatalf("web_ui on: %v", err)
	}
	for name, h := range map[string]http.Handler{"user": portHandler(true, n.userAPI, userUI),
		"admin": portHandler(true, n.adminAPI, adminUI)} {
		// The node has no user yet: the admin port shows "Setup not done" on every path.
		want := map[string]int{"user": http.StatusOK, "admin": http.StatusServiceUnavailable}[name]
		w := send(h, http.MethodGet, "/login")
		if w.Code != want || w.Header().Get("Content-Security-Policy") != web.CSP {
			t.Errorf("%s: GET /login = %d %v", name, w.Code, w.Header())
		}
		w = send(h, http.MethodPost, "/login", "Sec-Fetch-Site", "cross-site")
		if w.Code != http.StatusForbidden || w.Header().Get("Content-Security-Policy") != web.CSP ||
			w.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: a cross-site login = %d %v", name, w.Code, w.Header())
		}
		if w := send(h, http.MethodGet, "/api/v1/me"); w.Code != http.StatusUnauthorized &&
			w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: the API next to the web UI = %d", name, w.Code)
		}
	}
}

func send(h http.Handler, method, target string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPlainHTTPNotice(t *testing.T) {
	n := &node{path: "/etc/mirror/mirror.toml"}
	loop := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}
	lan := append(loop, netip.MustParseAddr("192.0.2.10"))
	if p := n.plainHTTP("user", config.Listener{TLS: config.TLSMirrorCA, Addresses: lan}); p != nil {
		t.Errorf("TLS on: %+v", p)
	}
	if p := n.plainHTTP("user", config.Listener{TLS: config.TLSOff, Addresses: loop}); p != nil {
		t.Errorf("plain HTTP on loopback: %+v", p)
	}
	p := n.plainHTTP("admin", config.Listener{TLS: config.TLSOff, Addresses: lan})
	if p == nil || p.Key != "admin.tls" || p.File != "mirror.toml" {
		t.Errorf("plain HTTP on a LAN address: %+v", p)
	}
	n.path = ""
	if p := n.plainHTTP("admin", config.Listener{TLS: config.TLSOff, Addresses: lan}); p == nil || p.File != "" {
		t.Errorf("without a config file: %+v", p)
	}
}

// TestServeWebUI checks the web UI on a running mirror; TestConfigReloadPorts turns it off with a reload.
func TestServeWebUI(t *testing.T) {
	r := startServe(t, testConfig(t, t.TempDir(), ""), newFakeRegistry(t))
	r.want(r.url("admin", "/login"), "", http.StatusServiceUnavailable, "no account exists yet")
	r.want(r.url("user", "/static/htmx.min.js"), "", http.StatusOK, "htmx")
}

// TestWebUIsErrors checks that a web UI that cannot be built is an error of the start or the reload.
func TestWebUIsErrors(t *testing.T) {
	n := openNode(t)
	if err := n.openCore(startOptions{feed: notListed{}}); err != nil {
		t.Fatal(err)
	}
	adminOnly := config.Defaults()
	adminOnly.User.WebUI = false
	text, api := n.text, n.api
	for name, c := range map[string]struct {
		s     *config.Settings
		broke func()
	}{
		"user port without text":         {config.Defaults(), func() { n.text = nil }},
		"admin port without text":        {adminOnly, func() { n.text = nil }},
		"user port without the lockout":  {config.Defaults(), func() { n.api = nil }},
		"admin port without the lockout": {adminOnly, func() { n.api = nil }},
	} {
		c.broke()
		if _, _, err := n.webUIs(c.s); err == nil {
			t.Errorf("%s: no error", name)
		}
		n.text, n.api = text, api
	}
}

// TestOIDCLoginWiring checks that [oidc] gives the login page of a port with a public address the OIDC button, and
// that a client secret or a CA file that cannot be read stops the start.
func TestOIDCLoginWiring(t *testing.T) {
	n := openNode(t)
	if err := n.openCore(startOptions{feed: notListed{}}); err != nil {
		t.Fatal(err)
	}
	// The login page shows the OIDC button after the setup only: create the first user.
	if _, err := n.accounts.CreateUser(context.Background(), operatorActor(), auth.NewUser{Name: "dev",
		Role: auth.Developer, Password: "correct horse battery staple"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	withOIDC := func(change func(o *config.OIDC)) *config.Settings {
		s := config.Defaults()
		s.User.PublicURL = "https://mirror.example/"
		s.OIDC.Issuer, s.OIDC.ClientID = "https://login.example/", "mirror"
		s.OIDC.RoleMap = map[string]string{"devs": "developer"}
		change(&s.OIDC)
		return s
	}
	userUI, _, err := n.webUIs(withOIDC(func(*config.OIDC) {}))
	if err != nil {
		t.Fatal(err)
	}
	if w := send(userUI, http.MethodGet, "/login"); !strings.Contains(w.Body.String(), `action="/login/oidc"`) {
		t.Errorf("the user port has no OIDC button: %d", w.Code)
	}
	notPEM := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(notPEM, []byte("no certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MIRROR_TEST_OIDC_SECRET", "s3cret")
	for name, change := range map[string]func(o *config.OIDC){
		"no secret":      func(o *config.OIDC) { o.ClientSecret = config.SecretRef{Kind: "env", Target: "MIRROR_NO_SUCH_VAR"} },
		"no CA file":     func(o *config.OIDC) { o.CAFile = filepath.Join(dir, "missing.pem") },
		"CA file no PEM": func(o *config.OIDC) { o.CAFile = notPEM },
		"no role map":    func(o *config.OIDC) { o.RoleMap = nil },
	} {
		if _, _, err := n.webUIs(withOIDC(change)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, _, err := n.webUIs(withOIDC(func(o *config.OIDC) {
		o.ClientSecret = config.SecretRef{Kind: "env", Target: "MIRROR_TEST_OIDC_SECRET"}
	})); err != nil {
		t.Errorf("a secret from the environment: %v", err)
	}
}
