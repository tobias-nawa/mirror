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

// fakeCore answers a login with a fixed result, and reads the form as the core does.
type fakeCore struct {
	res    LoginResult
	header map[string]string
}

func (c fakeCore) submit(w http.ResponseWriter, r *http.Request) LoginResult {
	_ = r.ParseForm()
	for k, v := range c.header {
		w.Header().Set(k, v)
	}
	return c.res
}

type siteEnv struct {
	state   LoginState
	err     error
	core    fakeCore
	viewer  *Viewer
	setErr  error
	chosen  string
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

// localPath is the rule of the core in short: a path that starts with one slash.
func localPath(p string) (string, bool) {
	return p, strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//")
}

func (e *siteEnv) opts(t *testing.T, admin bool) SiteOptions {
	t.Helper()
	o := SiteOptions{Admin: admin, Pages: testPages, PagesDir: "pages", Texts: testTexts,
		Lang:      func(r *http.Request) (string, bool) { return r.Header.Get("Accept-Language"), true },
		State:     func(context.Context) (LoginState, error) { return e.state, e.err },
		SetupDone: func(context.Context) (bool, error) { return e.state.SetupDone, e.err },
		Submit:    e.core.submit,
		Logout:    http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }),
		Require:   func(next http.Handler) http.Handler { return next },
		SetLanguage: func(_ *http.Request, choice string) error {
			e.chosen = choice
			return e.setErr
		},
		LocalPath: localPath,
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
			[]string{"en:login.session-ended", "en:login.session-idle minutes=<bdi>30</bdi>", `name="password"`}, nil},
		{"lifetime", false, on, "/login?ended=max-age", []string{"en:login.session-age hours=<bdi>12</bdi>"}, nil},
		{"unknown end", false, on, "/login?ended=%3Cb%3E", nil, []string{"login.session", "<b>"}},
		{"next", true, on, "/login?next=%2Fmirrors", []string{`<input type="hidden" name="next" value="/mirrors">`,
			`href="/login?form=break-glass&amp;next=%2fmirrors"`}, nil},
		{"next in the break-glass form", true, on, "/login?form=break-glass&next=%2Fmirrors",
			[]string{`name="next" value="/mirrors"`, `href="/login?next=%2fmirrors"`}, nil},
		{"next to another host", false, on, "/login?next=%2F%2Fevil.example", nil, []string{"evil", `name="next"`}},
		{"next to the start page", false, on, "/login?next=%2F", nil, []string{`name="next"`}},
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
	local := url.Values{"name": {"alice"}, "password": {"secret words"}, "next": {"/mirrors"}}
	glass := url.Values{"secret": {"break glass secret"}}
	tests := []struct {
		name          string
		admin         bool
		core          fakeCore
		form          url.Values
		status        int
		want, refuses []string
	}{
		{"wrong", false, fakeCore{res: LoginResult{Code: LoginWrong}}, local, 401,
			[]string{"! <span", "en:login.failed", "en:login.wrong", `value="alice"`, `name="next" value="/mirrors"`},
			[]string{"secret words"}},
		{"wait", false, fakeCore{res: LoginResult{Code: LoginWait, Failures: 6, Wait: 60 * time.Second},
			header: map[string]string{"Retry-After": "60"}}, local, 429,
			[]string{"en:login.wait count=<bdi>6</bdi> seconds=<bdi>60</bdi>", "disabled>",
				"en:login.disabled-for seconds=<bdi>60</bdi>"}, nil},
		{"locked address", false, fakeCore{res: LoginResult{Code: LoginAddressLocked}}, local, 429,
			[]string{"en:login.address-locked"}, []string{"disabled>"}},
		{"no admin role", true, fakeCore{res: LoginResult{Code: LoginNoAdminRole}}, local, 403,
			[]string{"en:login.no-admin-role", `href="https://mirror.example/"`, "en:login.user-web-ui"},
			[]string{`name="password"`, "form=break-glass"}},
		{"unknown role", true, fakeCore{res: LoginResult{Code: LoginUnknownRole}}, local, 403,
			[]string{"en:login.unknown-role"}, nil},
		{"unavailable", false, fakeCore{res: LoginResult{Code: LoginUnavailable}}, local, 503,
			[]string{"en:login.unavailable"}, nil},
		{"form", false, fakeCore{res: LoginResult{Code: LoginFormUnreadable}}, local, 400,
			[]string{"en:login.form-unreadable"}, nil},
		{"break-glass", true, fakeCore{res: LoginResult{Code: LoginWrong}}, glass, 401,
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

// TestLoginSubmitOther checks a success, an API token, and a code the page does not know: none of them shows the
// text of the core, and an unknown code is plain text.
func TestLoginSubmitOther(t *testing.T) {
	on := LoginState{SetupDone: true, LocalAccounts: true}
	form := url.Values{"name": {"alice"}, "password": {"x"}}
	for next, want := range map[string]string{"/mirrors": "/mirrors", "//evil.example": "/", "": "/"} {
		e := &siteEnv{state: on, core: fakeCore{res: LoginResult{Code: LoginOK, Next: next},
			header: map[string]string{"Set-Cookie": "a=b"}}}
		w := post(e.site(t, false).LoginSubmit(), form)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != want || w.Header().Get("Set-Cookie") != "a=b" ||
			w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("success to %q: %d %v", next, w.Code, w.Header())
		}
	}
	for code, status := range map[string]int{LoginToken: 401, "something new": 500} {
		e := &siteEnv{state: on, core: fakeCore{res: LoginResult{Code: code}}}
		w := post(e.site(t, false).LoginSubmit(), form)
		if w.Code != status || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" ||
			w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d %v", code, w.Code, w.Header())
		}
	}
	e := &siteEnv{state: on, core: fakeCore{res: LoginResult{Code: LoginWrong}}, err: errors.New("closed")}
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
