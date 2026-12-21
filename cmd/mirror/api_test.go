// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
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
