// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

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
