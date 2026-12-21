// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fakeCore answers a login with a fixed status and text, and reads the form as the core does.
type fakeCore struct {
	status int
	text   string
	header map[string]string
}

func (c fakeCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	for k, v := range c.header {
		w.Header().Set(k, v)
	}
	if c.status == http.StatusSeeOther {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(c.status)
	_, _ = w.Write([]byte(c.text + "\n"))
}

type siteEnv struct {
	state   LoginState
	err     error
	core    fakeCore
	viewer  *Viewer
	options func(*SiteOptions)
}

func (e *siteEnv) site(t *testing.T, admin bool) *Site {
	t.Helper()
	s, err := NewSite(e.opts(t, admin))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *siteEnv) opts(t *testing.T, admin bool) SiteOptions {
	t.Helper()
	o := SiteOptions{Admin: admin, Pages: testPages, PagesDir: "pages", Texts: testTexts,
		Lang:  func(r *http.Request) (string, bool) { return r.Header.Get("Accept-Language"), true },
		State: func(context.Context) (LoginState, error) { return e.state, e.err },
		Submit: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			e.core.ServeHTTP(w, r)
		}),
		Viewer: func(*http.Request) (Viewer, bool) {
			if e.viewer == nil {
				return Viewer{}, false
			}
			return *e.viewer, true
		},
		Nav:         func(role string) []NavItem { return []NavItem{{Key: "nav." + role, Path: "/"}} },
		IdleTimeout: 30 * time.Minute, MaxSessionAge: 12 * time.Hour, UserWebURL: "https://mirror.example/"}
	if e.options != nil {
		e.options(&o)
	}
	return o
}

func get(h http.Handler, target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.Header.Set("Accept-Language", "en")
	h.ServeHTTP(w, r)
	return w
}

func post(h http.Handler, form url.Values) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept-Language", "en")
	h.ServeHTTP(w, r)
	return w
}

// contains fails for every want that body lacks and every refuse that it has.
func contains(t *testing.T, name, body string, want, refuse []string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(body, s) {
			t.Errorf("%s: no %q in\n%s", name, s, body)
		}
	}
	for _, s := range refuse {
		if strings.Contains(body, s) {
			t.Errorf("%s: %q in\n%s", name, s, body)
		}
	}
}

func TestLoginPage(t *testing.T) {
	on := LoginState{SetupDone: true, LocalAccounts: true, BreakGlass: true}
	tests := []struct {
		name          string
		admin         bool
		state         LoginState
		target        string
		want, refuses []string
	}{
		{"user port", false, on, "/login", []string{"en:login.title", `name="name"`, `name="password"`,
			`autocomplete="current-password"`}, []string{"login.break-glass", "secret", "login.session-ended"}},
		{"admin port", true, on, "/login", []string{`name="password"`, `href="/login?form=break-glass"`},
			[]string{`name="secret"`}},
		{"break-glass form", true, on, "/login?form=break-glass", []string{"en:login.break-glass<",
			`name="secret"`, "en:login.break-glass-alert", `<a class="next" href="/login">en:login.back`},
			[]string{`name="password"`, "form=break-glass"}},
		{"no break-glass admin", true, LoginState{SetupDone: true, LocalAccounts: true}, "/login?form=break-glass",
			[]string{`name="password"`}, []string{"secret", "login.break-glass"}},
		{"break-glass on the user port", false, on, "/login?form=break-glass", []string{`name="password"`},
			[]string{"secret"}},
		{"local accounts off", true, LoginState{SetupDone: true, BreakGlass: true}, "/login",
			[]string{"form=break-glass"}, []string{`name="password"`}},
		{"setup not done", false, LoginState{LocalAccounts: true}, "/login?ended=idle",
			[]string{"en:login.setup-not-done", "en:login.no-account"}, []string{"<form class", "session"}},
		{"idle", false, on, "/login?ended=idle",
			[]string{"en:login.session-ended", "en:login.session-idle minutes=30", `name="password"`}, nil},
		{"lifetime", false, on, "/login?ended=max-age", []string{"en:login.session-age hours=12"}, nil},
		{"unknown end", false, on, "/login?ended=%3Cb%3E", nil, []string{"login.session", "<b>"}},
	}
	for _, tt := range tests {
		e := &siteEnv{state: tt.state}
		w := get(e.site(t, tt.admin).LoginPage(), tt.target)
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", tt.name, w.Code)
		}
		checkSecure(t, tt.name, w.Header())
		contains(t, tt.name, w.Body.String(), tt.want, tt.refuses)
	}
}

func TestLoginPagePlainHTTPAndState(t *testing.T) {
	e := &siteEnv{state: LoginState{SetupDone: true, LocalAccounts: true}, options: func(o *SiteOptions) {
		o.PlainHTTP = &PlainHTTP{Key: "admin.tls", File: "mirror.toml"}
	}}
	w := get(e.site(t, true).LoginPage(), "/login")
	contains(t, "plain HTTP", w.Body.String(), []string{"en:login.plain-http", "en:login.clear-text",
		`<code>admin.tls = "off"</code>`, "mirror.toml"}, nil)
	e.err = errors.New("database closed")
	w = get(e.site(t, true).LoginPage(), "/login")
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("an unreadable state: %d", w.Code)
	}
	contains(t, "state", w.Body.String(), []string{"en:login.unavailable", "en:login.plain-http"},
		[]string{`name="password"`, "database"})
}

func TestLoginSubmit(t *testing.T) {
	on := LoginState{SetupDone: true, LocalAccounts: true, BreakGlass: true}
	local := url.Values{"name": {"alice"}, "password": {"secret words"}}
	glass := url.Values{"secret": {"break glass secret"}}
	tests := []struct {
		name          string
		admin         bool
		core          fakeCore
		form          url.Values
		status        int
		want, refuses []string
	}{
		{"wrong", false, fakeCore{status: 401, text: "login failed: wrong user name or password"}, local, 401,
			[]string{"! <span", "en:login.failed", "en:login.wrong", `value="alice"`}, []string{"secret words"}},
		{"wait", false, fakeCore{status: 429, text: "login failed: 6 failures; next try in 60 s",
			header: map[string]string{"Retry-After": "60"}}, local, 429,
			[]string{"en:login.wait count=6 seconds=60", "disabled>", "en:login.disabled-for seconds=60"}, nil},
		{"locked address", false, fakeCore{status: 429, text: "too many failed logins from this address; " +
			"retry later"}, local, 429, []string{"en:login.address-locked"}, []string{"disabled>"}},
		{"no admin role", true, fakeCore{status: 403, text: "login failed: this account has no admin role; " +
			"use the user web UI"}, local, 403, []string{"en:login.no-admin-role", `href="https://mirror.example/"`,
			"en:login.user-web-ui"}, []string{`name="password"`, "form=break-glass"}},
		{"unknown role", true, fakeCore{status: 403, text: "login failed: the role of this account is unknown " +
			"to this version of mirror; ask an admin"}, local, 403, []string{"en:login.unknown-role"}, nil},
		{"unavailable", false, fakeCore{status: 500, text: "mirror cannot check the login now; retry later"},
			local, 500, []string{"en:login.unavailable"}, nil},
		{"form", false, fakeCore{status: 400, text: "the login form cannot be read"}, local, 400,
			[]string{"en:login.form-unreadable"}, nil},
		{"break-glass", true, fakeCore{status: 401, text: "login failed: wrong user name or password"}, glass, 401,
			[]string{`name="secret"`, "en:login.wrong"}, []string{`name="password"`, "break glass secret"}},
	}
	for _, tt := range tests {
		e := &siteEnv{state: on, core: tt.core}
		w := post(e.site(t, tt.admin).LoginSubmit(), tt.form)
		if w.Code != tt.status || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("%s: %d %v", tt.name, w.Code, w.Header())
		}
		if ra := tt.core.header["Retry-After"]; w.Header().Get("Retry-After") != ra {
			t.Errorf("%s: Retry-After %q, want %q", tt.name, w.Header().Get("Retry-After"), ra)
		}
		checkSecure(t, tt.name, w.Header())
		contains(t, tt.name, w.Body.String(), tt.want, tt.refuses)
	}
}

// TestLoginSubmitPassesThrough checks that a success and an answer the page does not know reach the browser as the
// core wrote them.
func TestLoginSubmitPassesThrough(t *testing.T) {
	on := LoginState{SetupDone: true, LocalAccounts: true}
	form := url.Values{"name": {"alice"}, "password": {"x"}}
	e := &siteEnv{state: on, core: fakeCore{status: 303, header: map[string]string{"Set-Cookie": "a=b"}}}
	w := post(e.site(t, false).LoginSubmit(), form)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" || w.Header().Get("Set-Cookie") != "a=b" {
		t.Errorf("success: %d %v", w.Code, w.Header())
	}
	for _, c := range []fakeCore{
		{status: 401, text: "the web UI takes no API token; send it to the API under /api/v1"},
		{status: 403, text: "login failed: wrong user name or password"},
		{status: 401, text: "login failed: 6 failures; next try in 60 s"},
		{status: 429, text: "login failed: 6 failures; next try in 60 s or later"},
	} {
		e.core = c
		w := post(e.site(t, false).LoginSubmit(), form)
		if w.Code != c.status || w.Body.String() != c.text+"\n" {
			t.Errorf("%d %q: %d %q", c.status, c.text, w.Code, w.Body)
		}
	}
	e.core, e.err = fakeCore{status: 401, text: "login failed: wrong user name or password"}, errors.New("closed")
	if w := post(e.site(t, false).LoginSubmit(), form); w.Code != http.StatusServiceUnavailable ||
		!strings.Contains(w.Body.String(), "login.unavailable") {
		t.Errorf("a failure with an unreadable state: %d %q", w.Code, w.Body)
	}
}

func TestSitePage(t *testing.T) {
	e := &siteEnv{}
	h := e.site(t, false).Page("home", func(*http.Request) any { return "content" })
	if w := get(h, "/"); w.Code != http.StatusInternalServerError {
		t.Errorf("a page without a viewer: %d", w.Code)
	}
	e.viewer = &Viewer{Name: "carol", Role: "developer"}
	w := get(e.site(t, false).Page("home", func(*http.Request) any { return "content" }), "/")
	contains(t, "page", w.Body.String(), []string{"<bdi>carol</bdi>", "en:nav.developer", `aria-current="page"`,
		`<p id="data">content</p>`}, nil)
	w = get(e.site(t, false).Page("home", nil), "/")
	contains(t, "page without data", w.Body.String(), []string{`<p id="data"></p>`}, nil)
	if _, err := NewSite(SiteOptions{}); err == nil {
		t.Error("NewSite without options: no error")
	}
	if w := get(e.site(t, false).Static(), "/static/mirror.css"); w.Code != http.StatusOK {
		t.Errorf("Static: %d", w.Code)
	}
	e.options = func(o *SiteOptions) { o.Texts = nil }
	if _, err := NewSite(e.opts(t, false)); err == nil {
		t.Error("NewSite without a language: no error")
	}
}

func TestRecorder(t *testing.T) {
	r := newRecorder()
	big := strings.Repeat("x", maxAnswer+10)
	if n, err := r.Write([]byte(big)); n != len(big) || err != nil || r.body.Len() != maxAnswer {
		t.Errorf("Write = %d %v, kept %d", n, err, r.body.Len())
	}
	if _, _ = r.Write([]byte("y")); r.body.Len() != maxAnswer {
		t.Errorf("a write past the limit kept %d", r.body.Len())
	}
}
