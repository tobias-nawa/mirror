// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
)

const wrongPassword = "wrong password, long enough"

// TestLoginHandler checks the answers of POST /login.
func TestLoginHandler(t *testing.T) {
	e := newWebEnv(t, false)
	if rec := serve(e.user.Login(), webRequest(http.MethodGet, LoginPath, "192.0.2.1", nil)); rec.Code !=
		http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
		t.Errorf("GET /login: %d", rec.Code)
	}
	rec := e.login(e.user, "192.0.2.1", "dev", wrongPassword)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "wrong user name or password") {
		t.Errorf("a wrong password: %d %q", rec.Code, rec.Body)
	}
	if unknown := e.login(e.user, "192.0.2.1", "nobody", wrongPassword); unknown.Body.String() != rec.Body.String() ||
		unknown.Code != rec.Code {
		t.Errorf("an unknown name answers %d %q, a wrong password %d %q", unknown.Code, unknown.Body, rec.Code,
			rec.Body)
	}
	if rec := e.login(e.admin, "192.0.2.2", "dev", testPassword); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "no admin role") {
		t.Errorf("a developer on the admin port: %d %q", rec.Code, rec.Body)
	}
	if rec := serve(e.user.Login(), webRequest(http.MethodPost, LoginPath, "", url.Values{"name": {"dev"},
		"password": {testPassword}})); rec.Code != http.StatusInternalServerError {
		t.Errorf("a login without a client address: %d", rec.Code)
	}
	r := webRequest(http.MethodPost, LoginPath, "192.0.2.1", url.Values{"name": {"dev"}, "password": {testPassword}})
	r.Header.Set("Authorization", "Basic eDp5")
	if rec := serve(e.user.Login(), r); rec.Code != http.StatusUnauthorized {
		t.Errorf("a login with an Authorization header: %d", rec.Code)
	}
	big := url.Values{"name": {"dev"}, "password": {strings.Repeat("x", maxLoginForm)}}
	if rec := serve(e.user.Login(), webRequest(http.MethodPost, LoginPath, "192.0.2.1", big)); rec.Code !=
		http.StatusBadRequest {
		t.Errorf("a login form over the limit: %d", rec.Code)
	}
	query := webRequest(http.MethodPost, LoginPath+"?name=dev&password="+url.QueryEscape(testPassword), "192.0.2.3",
		url.Values{})
	if rec := serve(e.user.Login(), query); rec.Code != http.StatusUnauthorized {
		t.Errorf("a password in the query: %d", rec.Code)
	}
}

// TestLoginHandlerWaits checks that the 5th failure of a name answers 429 with the wait in Retry-After.
func TestLoginHandlerWaits(t *testing.T) {
	e := newWebEnv(t, false)
	for i := range 4 {
		if rec := e.login(e.user, "192.0.2.1", "dev", wrongPassword); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i+1, rec.Code)
		}
	}
	rec := e.login(e.user, "192.0.2.1", "dev", wrongPassword)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "30" ||
		!strings.Contains(rec.Body.String(), "5 failures; next try in 30 s") {
		t.Fatalf("5th failure: %d %q %q", rec.Code, rec.Header().Get("Retry-After"), rec.Body)
	}
	// The right password from another address waits too: the wait belongs to the name.
	if rec := e.login(e.user, "198.51.100.9", "dev", testPassword); rec.Code != http.StatusTooManyRequests {
		t.Errorf("the right password during the wait: %d", rec.Code)
	}
}

// TestLoginLockout checks the lockout of an address after 10 failed credentials in a minute: 429 for 5 minutes
// without a check, also for the right password; another address is not locked out.
func TestLoginLockout(t *testing.T) {
	e := newWebEnv(t, false)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	e.lock.now = func() time.Time { return now }
	for i := range 10 {
		if rec := e.login(e.user, "192.0.2.1", "user"+string(rune('a'+i)), wrongPassword); rec.Code !=
			http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i+1, rec.Code)
		}
	}
	rec := e.login(e.admin, "192.0.2.1", "admin", testPassword)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "300" {
		t.Fatalf("a locked out address: %d %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if rec := e.login(e.user, "192.0.2.2", "dev", testPassword); rec.Code != http.StatusSeeOther {
		t.Errorf("another address: %d", rec.Code)
	}
	now = now.Add(5 * time.Minute)
	if rec := e.login(e.admin, "192.0.2.1", "admin", testPassword); rec.Code != http.StatusSeeOther {
		t.Errorf("after the lockout: %d", rec.Code)
	}
}

// TestBreakGlassForm checks the break-glass form: the secret alone logs in on the admin port, and on the user port
// it fails like a wrong password. Every try raises the alert break-glass-login.
func TestBreakGlassForm(t *testing.T) {
	e := newWebEnv(t, false)
	var logged strings.Builder
	e.user.log = slog.New(slog.NewTextHandler(&logged, nil))
	e.admin.log = e.user.log
	secret, err := e.m.CreateBreakGlass(context.Background(), operator("root"))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"secret": {secret.Reveal()}}
	if rec := serve(e.user.Login(), webRequest(http.MethodPost, LoginPath, "192.0.2.1", form)); rec.Code !=
		http.StatusUnauthorized {
		t.Errorf("break-glass on the user port: %d", rec.Code)
	}
	if rec := serve(e.admin.Login(), webRequest(http.MethodPost, LoginPath, "192.0.2.1", form)); rec.Code !=
		http.StatusSeeOther {
		t.Errorf("break-glass on the admin port: %d %q", rec.Code, rec.Body)
	}
	e.login(e.user, "192.0.2.1", "dev", testPassword)
	out := logged.String()
	if strings.Count(out, "alert=break-glass-login") != 2 || !strings.Contains(out, "port=user tries=1 failed=1") ||
		!strings.Contains(out, "port=admin tries=1 failed=0") || strings.Contains(out, secret.Reveal()) {
		t.Errorf("alerts:\n%s", out)
	}
}

// TestBreakGlassAlertLimit checks that the alert lines of a flood of break-glass tries come at most once in each
// period: the first try at once, the rest of the period in one line with their count at its end.
func TestBreakGlassAlertLimit(t *testing.T) {
	l := newAlertLimit(50 * time.Millisecond)
	lines := make(chan [2]int, 10)
	write := func(tries, failed int) { lines <- [2]int{tries, failed} }
	l.add(true, write)
	if got := <-lines; got != [2]int{1, 1} {
		t.Fatalf("the first line: %v", got)
	}
	for i := range 5 {
		l.add(i%2 == 0, write)
	}
	select {
	case got := <-lines:
		t.Fatalf("a line within the period: %v", got)
	default:
	}
	if got := <-lines; got != [2]int{5, 3} {
		t.Errorf("the line at the end of the period: %v", got)
	}
	l.flush(write)
	select {
	case got := <-lines:
		t.Errorf("a line without tries: %v", got)
	default:
	}
}

// TestLoginEntriesInAuditLog checks the entries of logins and of an end by time through the real audit log: a
// failed login names the client address as the actor, on its port; an end by a sweep is by mirror itself, on no
// port.
func TestLoginEntriesInAuditLog(t *testing.T) {
	e := newWebEnv(t, false)
	e.login(e.user, "192.0.2.1", "nobody", wrongPassword)
	ck := cookieOf(t, e.login(e.admin, "192.0.2.5", "admin", testPassword))
	all := allEntries(t, e.log)
	fail, login := all[len(all)-2], all[len(all)-1]
	if fail.Kind != audit.LoginFail || fail.Actor != "address:192.0.2.1" || fail.Port != audit.UserPort ||
		fail.Address != "192.0.2.1" {
		t.Errorf("failed login entry %+v", fail)
	}
	if login.Kind != audit.Login || login.Actor != "user:1" || login.Port != audit.AdminPort ||
		strings.Contains(string(login.Details), ck.Value) {
		t.Errorf("login entry %+v", login)
	}
	wantKinds(t, e.log, audit.LoginFail, audit.Login)
}

// TestSessionEndEntries checks the entries of ends of a session through the real audit log: one by an operator on
// the host, and one by mirror itself, on the port of the request that found the session over or on no port for a
// sweep.
func TestSessionEndEntries(t *testing.T) {
	e := newWebEnv(t, false)
	ctx := context.Background()
	e.login(e.user, "192.0.2.1", "dev", testPassword)
	sessions, err := e.m.Sessions(ctx, operator("root"), 0)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions %+v, %v", sessions, err)
	}
	if err := e.m.EndSession(ctx, operator("root"), sessions[0].Ref); err != nil {
		t.Fatal(err)
	}
	all := allEntries(t, e.log)
	if end := all[len(all)-1]; end.Kind != audit.SessionEnd || end.Actor != "local:root" ||
		end.Port != audit.LocalSocket {
		t.Errorf("session end entry %+v", end)
	}
	addr := netip.MustParseAddr("192.0.2.1")
	for _, c := range []struct {
		o    auth.Origin
		port audit.Port
		ok   bool
	}{
		{auth.Origin{}, audit.NoPort, true},
		{auth.Origin{Port: auth.UserPort, Address: addr}, audit.UserPort, true},
		{auth.Origin{Port: auth.AdminPort, Address: addr}, audit.AdminPort, true},
		{auth.Origin{Port: auth.UserPort}, "", false},
		{auth.Origin{Address: addr}, "", false},
	} {
		port, err := changePort(auth.SystemActor(c.o), c.o)
		if (err == nil) != c.ok || port != c.port {
			t.Errorf("mirror itself from %+v: %q, %v", c.o, port, err)
		}
	}
}

// TestProtect checks the protection against requests from another origin around every route of a web port.
func TestProtect(t *testing.T) {
	reached := false
	h := Protect(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		reached = true
		rw.WriteHeader(http.StatusNoContent)
	}), nil)
	session := &http.Cookie{Name: "__Host-mirror_admin", Value: "x"}
	for _, c := range []struct {
		name    string
		method  string
		headers map[string]string
		cookie  *http.Cookie
		ok      bool
	}{
		{"same origin", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-origin"}, session, true},
		{"typed in the address bar", http.MethodPost, map[string]string{"Sec-Fetch-Site": "none"}, session, true},
		{"another site", http.MethodPost, map[string]string{"Sec-Fetch-Site": "cross-site"}, session, false},
		{"the other port", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-site"}, session, false},
		{"origin of the other port", http.MethodPost, map[string]string{"Origin": "https://example.com:5477"},
			session, false},
		{"origin of this port", http.MethodPost, map[string]string{"Origin": "https://example.com:4477"}, session,
			true},
		{"a script without a cookie", http.MethodPost, nil, nil, true},
		{"a cookie without either header", http.MethodPost, nil, session, false},
		{"a plain HTTP cookie without either header", http.MethodDelete, nil,
			&http.Cookie{Name: "mirror_user", Value: "x"}, false},
		{"GET from another site", http.MethodGet, map[string]string{"Sec-Fetch-Site": "cross-site"}, session, true},
		{"HEAD with a cookie and no header", http.MethodHead, nil, session, true},
	} {
		reached = false
		r := webRequest(c.method, "https://example.com:4477/api/v1/mirrors", "192.0.2.1", nil)
		for k, v := range c.headers {
			r.Header.Set(k, v)
		}
		if c.cookie != nil {
			r.AddCookie(c.cookie)
		}
		rec := serve(h, r)
		if reached != c.ok || (!c.ok && rec.Code != http.StatusForbidden) {
			t.Errorf("%s: reached %v, answer %d", c.name, reached, rec.Code)
		}
		for k := range rec.Header() {
			if strings.HasPrefix(k, "Access-Control-") {
				t.Errorf("%s: CORS header %s", c.name, k)
			}
		}
	}
	denied := false
	custom := Protect(http.NotFoundHandler(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		denied = true
		rw.WriteHeader(http.StatusForbidden)
	}))
	r := webRequest(http.MethodPost, "/", "192.0.2.1", nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if serve(custom, r); !denied {
		t.Error("the deny handler was not called")
	}
}

// TestHasSessionCookie checks every name of a session cookie of mirror, for the refusal session-on-api.
func TestHasSessionCookie(t *testing.T) {
	for _, n := range []string{"__Host-mirror_user", "__Host-mirror_admin", "mirror_user", "mirror_admin"} {
		r := webRequest(http.MethodGet, "/api/v1/me", "", nil)
		r.AddCookie(&http.Cookie{Name: n, Value: "x"})
		if !HasSessionCookie(r) {
			t.Errorf("cookie %s is not a session cookie", n)
		}
	}
	r := webRequest(http.MethodGet, "/api/v1/me", "", nil)
	r.AddCookie(&http.Cookie{Name: "other", Value: "x"})
	if HasSessionCookie(r) {
		t.Error("another cookie is a session cookie")
	}
}

func TestNewWebRefused(t *testing.T) {
	st, _, _ := openStores(t)
	m, _ := accounts(t, st)
	for _, opt := range []WebOptions{
		{Port: auth.RepositoryPort, Lockout: NewLockout(nil)},
		{Port: auth.MetricsPort, Lockout: NewLockout(nil)},
		{Port: auth.UserPort},
	} {
		if _, err := NewWeb(m, opt); err == nil {
			t.Errorf("NewWeb(%+v) passed", opt)
		}
	}
	if _, err := NewWeb(nil, WebOptions{Port: auth.UserPort, Lockout: NewLockout(nil)}); err == nil {
		t.Error("NewWeb without accounts passed")
	}
}

// TestLoginReplacesCookie checks that a login with the session cookie of the port ends that session, so a cookie
// copied before the login is worthless after it.
func TestLoginReplacesCookie(t *testing.T) {
	e := newWebEnv(t, false)
	page := e.user.RequireSession(http.NotFoundHandler())
	old := cookieOf(t, e.login(e.user, "192.0.2.1", "dev", testPassword))
	r := withCookie(webRequest(http.MethodPost, LoginPath, "192.0.2.1", url.Values{"name": {"dev"},
		"password": {testPassword}}), old)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	fresh := cookieOf(t, serve(e.user.Login(), r))
	if rec := serve(page, withCookie(webRequest(http.MethodGet, "/", "192.0.2.1", nil), old)); rec.Code !=
		http.StatusSeeOther {
		t.Errorf("the replaced cookie: %d", rec.Code)
	}
	if rec := serve(page, withCookie(webRequest(http.MethodGet, "/", "192.0.2.1", nil), fresh)); rec.Code !=
		http.StatusNotFound {
		t.Errorf("the new cookie: %d", rec.Code)
	}
	all := allEntries(t, e.log)
	if end := all[len(all)-1]; end.Kind != audit.SessionEnd || !strings.Contains(string(end.Details), "replaced") {
		t.Errorf("last entry %+v", end)
	}
}
