// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// webEnv is the session handlers of the user port and the admin port on real accounts and a real audit log.
type webEnv struct {
	t     *testing.T
	m     *auth.Manager
	log   *audit.Log
	user  *Web
	admin *Web
	api   *API
}

// webAPI returns the API part of the core on st, which holds the lockout of client addresses of the node.
func webAPI(t *testing.T, st *store.Store, m *auth.Manager, log *audit.Log) *API {
	t.Helper()
	a, err := NewAPI(APIOptions{Store: st, Accounts: m, Audit: log, Settings: config.Defaults(), NodeID: "node-1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	return a
}

func newWebEnv(t *testing.T, plain bool) *webEnv {
	t.Helper()
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	e := &webEnv{t: t, m: m, log: log, api: webAPI(t, st, m, log)}
	var err error
	if e.user, err = NewWeb(m, WebOptions{Port: auth.UserPort, PlainHTTP: plain, API: e.api}); err != nil {
		t.Fatal(err)
	}
	if e.admin, err = NewWeb(m, WebOptions{Port: auth.AdminPort, PlainHTTP: plain, API: e.api}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []auth.NewUser{{Name: "admin", Role: auth.Admin, Password: testPassword},
		{Name: "dev", Role: auth.Developer, Password: testPassword}} {
		if _, err := m.CreateUser(context.Background(), operator("root"), u); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// webRequest builds a request from the client address addr; form, when set, is the body of a login form.
func webRequest(method, target, addr string, form url.Values) *http.Request {
	var r *http.Request
	if form != nil {
		r = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	if addr != "" {
		r = r.WithContext(WithClientAddress(r.Context(), netip.MustParseAddr(addr)))
	}
	return r
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// login logs name in on w from addr and returns the answer.
func (e *webEnv) login(w *Web, addr, name, pw string) *httptest.ResponseRecorder {
	return serve(w.Login(), webRequest(http.MethodPost, LoginPath, addr, url.Values{"name": {name}, "password": {pw}}))
}

// cookieOf returns the session cookie that rec sets.
func cookieOf(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cs := rec.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("%d cookies, want 1: %v", len(cs), rec.Header().Values("Set-Cookie"))
	}
	return cs[0]
}

// TestCookieAttributes checks the session cookie of both ports with TLS and in plain HTTP mode.
func TestCookieAttributes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		plain  bool
		port   auth.Port
		name   string
		secure bool
	}{
		{false, auth.UserPort, "__Host-mirror_user", true},
		{false, auth.AdminPort, "__Host-mirror_admin", true},
		{true, auth.UserPort, "mirror_user", false},
		{true, auth.AdminPort, "mirror_admin", false},
	} {
		e := newWebEnv(t, c.plain)
		w := e.user
		if c.port == auth.AdminPort {
			w = e.admin
		}
		rec := e.login(w, "192.0.2.1", "admin", testPassword)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
			t.Fatalf("%s: login answered %d %q", c.name, rec.Code, rec.Body)
		}
		ck := checkSessionCookie(t, rec, c.name, c.secure)
		if w.CookieName() != c.name {
			t.Errorf("CookieName() = %s, want %s", w.CookieName(), c.name)
		}
		out := serve(w.Logout(), withCookie(webRequest(http.MethodPost, LogoutPath, "192.0.2.1", nil), ck))
		gone := cookieOf(t, out)
		if gone.Name != c.name || gone.MaxAge != -1 || gone.Value != "" || gone.Secure != c.secure {
			t.Errorf("%s: logout cookie %s", c.name, out.Header().Get("Set-Cookie"))
		}
	}
}

// checkSessionCookie checks the cookie that the login answer rec sets: the name, Secure as secure, HttpOnly,
// SameSite=Strict, Path=/, no Domain, no Max-Age, and no Expires; and that the answer is not cached.
func checkSessionCookie(t *testing.T, rec *httptest.ResponseRecorder, name string, secure bool) *http.Cookie {
	t.Helper()
	line := rec.Header().Get("Set-Cookie")
	ck := cookieOf(t, rec)
	if ck.Name != name || ck.Secure != secure || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode ||
		ck.Path != "/" || len(ck.Value) != 43 {
		t.Errorf("%s: cookie %s", name, line)
	}
	for _, bad := range []string{"Domain", "Max-Age", "Expires"} {
		if strings.Contains(line, bad) {
			t.Errorf("%s: cookie %s has %s", name, line, bad)
		}
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%s: a login answer may be cached", name)
	}
	return ck
}

func withCookie(r *http.Request, cs ...*http.Cookie) *http.Request {
	for _, c := range cs {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	return r
}

// TestRequireSession checks the guard of the web UI routes: a valid session of the port reaches the page with its
// person; no session, a session of the other port, two cookies of the name, and an API token do not. Without a
// session a GET or HEAD goes to the login page and every other method gets 401.
func TestRequireSession(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, false)
	var seen auth.Actor
	page := e.user.RequireSession(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		seen, _ = SessionActor(r.Context())
		rw.WriteHeader(http.StatusNoContent)
	}))
	user := cookieOf(t, e.login(e.user, "192.0.2.1", "dev", testPassword))
	admin := cookieOf(t, e.login(e.admin, "192.0.2.1", "admin", testPassword))
	rec := serve(page, withCookie(webRequest(http.MethodGet, "/", "192.0.2.1", nil), user))
	if p, ok := seen.Person(); rec.Code != http.StatusNoContent || !ok || p.Name != "dev" {
		t.Fatalf("a valid session: %d, %+v", rec.Code, seen)
	}
	adminAsUser := &http.Cookie{Name: user.Name, Value: admin.Value}
	for _, c := range []struct {
		name    string
		cookies []*http.Cookie
		cleared bool
	}{
		{"no cookie", nil, false},
		{"the cookie of the admin port", []*http.Cookie{admin}, false},
		{"a session of the admin port under the user name", []*http.Cookie{adminAsUser}, true},
		{"two cookies of the name", []*http.Cookie{user, user}, false},
		{"a malformed id", []*http.Cookie{{Name: user.Name, Value: "x"}}, true},
	} {
		for method, status := range map[string]int{http.MethodGet: http.StatusSeeOther,
			http.MethodHead: http.StatusSeeOther, http.MethodPost: http.StatusUnauthorized,
			http.MethodDelete: http.StatusUnauthorized} {
			rec := serve(page, withCookie(webRequest(method, "/", "192.0.2.1", nil), c.cookies...))
			if rec.Code != status || (status == http.StatusSeeOther) != (rec.Header().Get("Location") == LoginPath) {
				t.Errorf("%s, %s: %d %q", c.name, method, rec.Code, rec.Header().Get("Location"))
			}
			if got := rec.Header().Get("Set-Cookie") != ""; got != c.cleared {
				t.Errorf("%s, %s: cookie cleared %v, want %v", c.name, method, got, c.cleared)
			}
		}
	}
	r := withCookie(webRequest(http.MethodGet, "/", "192.0.2.1", nil), user)
	r.Header.Set("Authorization", "Bearer mirror_api_0123456789abcdef_"+strings.Repeat("0", 64))
	if rec := serve(page, r); rec.Code != http.StatusUnauthorized {
		t.Errorf("an API token on a web UI route: %d", rec.Code)
	}
}

// TestLogoutHandler checks that a logout ends the session on the server, also when the cookie was copied, and that
// a logout needs POST.
func TestLogoutHandler(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, false)
	page := e.user.RequireSession(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}))
	ck := cookieOf(t, e.login(e.user, "192.0.2.1", "dev", testPassword))
	if rec := serve(e.user.Logout(), withCookie(webRequest(http.MethodGet, LogoutPath, "192.0.2.1", nil), ck)); rec.Code !=
		http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
		t.Errorf("GET /logout: %d", rec.Code)
	}
	rec := serve(e.user.Logout(), withCookie(webRequest(http.MethodPost, LogoutPath, "192.0.2.1", nil), ck))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != LoginPath {
		t.Fatalf("logout: %d", rec.Code)
	}
	if rec := serve(page, withCookie(webRequest(http.MethodGet, "/", "192.0.2.1", nil), ck)); rec.Code !=
		http.StatusSeeOther {
		t.Errorf("the copied cookie after the logout: %d", rec.Code)
	}
	if rec := serve(e.user.Logout(), webRequest(http.MethodPost, LogoutPath, "192.0.2.1", nil)); rec.Code !=
		http.StatusSeeOther {
		t.Errorf("logout without a session: %d", rec.Code)
	}
	r := webRequest(http.MethodPost, LogoutPath, "192.0.2.1", nil)
	r.Header.Set("Authorization", "Bearer x")
	if rec := serve(e.user.Logout(), r); rec.Code != http.StatusUnauthorized {
		t.Errorf("logout with a token: %d", rec.Code)
	}
	wantKinds(t, e.log, audit.Login, audit.Logout)
}

// wantKinds checks that the newest entries of log have the kinds want, oldest first.
func wantKinds(t *testing.T, log *audit.Log, want ...audit.Kind) {
	t.Helper()
	all := allEntries(t, log)
	if len(all) < len(want) {
		t.Fatalf("%d entries, want at least %d", len(all), len(want))
	}
	for i, e := range all[len(all)-len(want):] {
		if e.Kind != want[i] {
			t.Errorf("entry %d is %s, want %s", i, e.Kind, want[i])
		}
	}
}

// TestRequireSessionEnded checks that a session past its idle timeout goes to the login page with the reason, and
// that its cookie is cleared.
func TestRequireSessionEnded(t *testing.T) {
	t.Parallel()
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	w, err := NewWeb(m, WebOptions{Port: auth.UserPort, API: webAPI(t, st, m, log)})
	if err != nil {
		t.Fatal(err)
	}
	id, err := m.CreateUser(context.Background(), operator("root"), auth.NewUser{Name: "dev", Role: auth.Developer,
		Password: testPassword})
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 32)
	raw[0] = 1
	login := time.Now().Add(-time.Hour)
	err = st.WriteAgreed(context.Background(), func(a *store.Agreed) error {
		return a.CreateSession(context.Background(), store.Session{IDSHA256: sha256.Sum256(raw), UserID: id,
			Port: store.SessionUserPort, CreatedAt: login, ExpiresAt: login.Add(12 * time.Hour)})
	})
	if err != nil {
		t.Fatal(err)
	}
	ck := &http.Cookie{Name: w.CookieName(), Value: base64.RawURLEncoding.EncodeToString(raw)}
	rec := serve(w.RequireSession(http.NotFoundHandler()), withCookie(webRequest(http.MethodGet, "/", "192.0.2.1",
		nil), ck))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != LoginPath+"?ended=idle" ||
		cookieOf(t, rec).MaxAge != -1 {
		t.Errorf("an idle session: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// TestWebDatabaseDown checks that the handlers refuse with 503 when the database cannot be read, never let a
// request through and never answer as for a wrong credential.
func TestWebDatabaseDown(t *testing.T) {
	t.Parallel()
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	api := webAPI(t, st, m, log)
	w, err := NewWeb(m, WebOptions{Port: auth.UserPort, API: api})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	ck := &http.Cookie{Name: w.CookieName(), Value: strings.Repeat("A", 42) + "E"}
	for name, h := range map[string]http.Handler{"page": w.RequireSession(http.NotFoundHandler()),
		"logout": w.Logout()} {
		rec := serve(h, withCookie(webRequest(http.MethodPost, "/", "192.0.2.1", nil), ck))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s with the database down: %d", name, rec.Code)
		}
	}
	rec := serve(w.Login(), webRequest(http.MethodPost, LoginPath, "192.0.2.1", url.Values{"name": {"dev"},
		"password": {testPassword}}))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("login with the database down: %d", rec.Code)
	}
	if api.lock.locked(netip.MustParseAddr("192.0.2.1"), time.Now()) != 0 || len(api.lock.m) != 0 {
		t.Error("a login the database could not check counted as a failure")
	}
}

func TestCookieValue(t *testing.T) {
	t.Parallel()
	const name = "__Host-mirror_user"
	for _, c := range []struct {
		lines []string
		want  string
		ok    bool
	}{
		{[]string{name + "=abc"}, "abc", true},
		{[]string{"a=1; " + name + "=abc ; b=2"}, "abc", true},
		{[]string{"a=1", name + "=abc"}, "abc", true},
		{[]string{";;" + name + "=abc;"}, "abc", true},
		{nil, "", false},
		{[]string{"a=1"}, "", false},
		{[]string{name + "=abc; " + name + "=def"}, "", false},
		{[]string{name + "=abc", name + "=abc"}, "", false},
		{[]string{name + "=abc; junk"}, "abc", true},
		{[]string{"junk; " + name + "=abc; =x"}, "abc", true},
		{[]string{name + "=abc; junk; " + name + "=def"}, "", false},
		{[]string{name}, "", false},
		{[]string{strings.Repeat("a=1;", 4000) + name + "=abc"}, "abc", true},
		{[]string{strings.Repeat("a=1;", 4000) + name + "=abc; " + name + "=def"}, "", false},
	} {
		got, ok := cookieValue(c.lines, name)
		if got != c.want || ok != c.ok {
			t.Errorf("cookieValue(%.60q) = %q, %v; want %q, %v", c.lines, got, ok, c.want, c.ok)
		}
	}
}

// FuzzCookieValue checks that the reading of Cookie header lines never panics, and that a value it returns is a
// value of the name in the lines.
func FuzzCookieValue(f *testing.F) {
	for _, s := range []string{"__Host-mirror_user=abc", "a=1; __Host-mirror_user=x", "x; y=", "=;=", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		v, ok := cookieValue([]string{line}, "__Host-mirror_user")
		if ok && !strings.Contains(line, "__Host-mirror_user") {
			t.Fatalf("a value %q from a line without the name", v)
		}
		if ok && strings.ContainsAny(v, ";") {
			t.Fatalf("value %q holds a separator", v)
		}
	})
}

// TestLoginState checks the setup, the local accounts, and the break-glass admin as the login page reads them.
func TestLoginState(t *testing.T) {
	t.Parallel()
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	api := webAPI(t, st, m, log)
	user, err := NewWeb(m, WebOptions{Port: auth.UserPort, API: api})
	if err != nil {
		t.Fatal(err)
	}
	admin, err := NewWeb(m, WebOptions{Port: auth.AdminPort, API: api})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if got, err := admin.LoginState(ctx); err != nil || got != (LoginState{LocalAccounts: true}) {
		t.Errorf("without a user: %+v %v", got, err)
	}
	if _, err := m.CreateUser(ctx, operator("root"), auth.NewUser{Name: "admin", Role: auth.Admin,
		Password: testPassword}); err != nil {
		t.Fatal(err)
	}
	want := LoginState{SetupDone: true, LocalAccounts: true}
	if got, err := admin.LoginState(ctx); err != nil || got != want {
		t.Errorf("admin port without the break-glass admin: %+v %v", got, err)
	}
	if _, err := m.CreateBreakGlass(ctx, operator("root")); err != nil {
		t.Fatal(err)
	}
	if got, err := user.LoginState(ctx); err != nil || got != want {
		t.Errorf("user port: %+v %v", got, err)
	}
	want.BreakGlass = true
	if got, err := admin.LoginState(ctx); err != nil || got != want {
		t.Errorf("admin port: %+v %v", got, err)
	}
	_ = st.Close()
	if _, err := admin.LoginState(ctx); err == nil {
		t.Error("admin port with a closed database: no error")
	}
	if _, err := user.LoginState(ctx); err != nil {
		t.Errorf("user port with a closed database, after the setup: %v", err)
	}
}

// TestLoginStateUnreadable checks that a database that cannot be read before the first user is an error.
func TestLoginStateUnreadable(t *testing.T) {
	t.Parallel()
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	w, err := NewWeb(m, WebOptions{Port: auth.UserPort, API: webAPI(t, st, m, log)})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if _, err := w.LoginState(context.Background()); err == nil {
		t.Error("no error")
	}
}

// TestSessionViewer checks the person that the header of a page shows.
func TestSessionViewer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if _, ok := SessionViewer(ctx); ok {
		t.Error("a context without a session has a viewer")
	}
	p := auth.Person{ID: 7, Name: "carol", Role: auth.Developer, Language: "de"}
	got, ok := SessionViewer(context.WithValue(ctx, actorKey{}, auth.PersonActor(p)))
	if !ok || got != (Viewer{Name: "carol", Role: "developer", Language: "de"}) {
		t.Errorf("SessionViewer = %+v %v", got, ok)
	}
	if _, ok := SessionViewer(context.WithValue(ctx, actorKey{}, auth.LocalActor("root"))); ok {
		t.Error("an operator on the host has a viewer")
	}
}
