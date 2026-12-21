// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/adminweb"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/i18n"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/userweb"
	"github.com/tobias-nawa/mirror/internal/web"
)

const webPassword = "correct horse battery staple"

// webEnv is the web UI of the user port and of the admin port on a real core, built as cmd/mirror builds them.
type webEnv struct {
	*apiEnv
	user, admin http.Handler
}

func newWebEnv(t *testing.T, withUser bool) *webEnv {
	t.Helper()
	e := &webEnv{apiEnv: newAPIEnv(t, withUser)}
	text, err := i18n.LoadEmbedded(func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	sessions := func(p auth.Port) *service.Web {
		w, err := service.NewWeb(e.accounts, service.WebOptions{Port: p, API: e.api, Logger: quiet})
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	us := sessions(auth.UserPort)
	uh, err := userweb.Handler(userweb.Options{Sessions: us, Account: us, Exemptions: user.New(e.api), Text: text,
		Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	as := sessions(auth.AdminPort)
	ah, err := adminweb.Handler(adminweb.Options{Sessions: as, Account: as, Ops: admin.New(e.api), Text: text,
		Version:    "1.0.0",
		UserWebURL: "https://mirror.example:5477/", Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	e.user, e.admin = withAddr(service.Protect(uh, nil)), withAddr(service.Protect(ah, nil))
	if withUser {
		if _, err := e.accounts.CreateUser(context.Background(), operator(), auth.NewUser{Name: "dev",
			Role: auth.Developer, Password: webPassword}); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// webSend sends a request to h; headers are pairs of name and value, and a form makes it a form post.
func webSend(h http.Handler, method, target string, form url.Values, headers ...string) *httptest.ResponseRecorder {
	var r *http.Request
	if form != nil {
		r = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// login logs name in on h and returns the session cookie as a Cookie header value.
func (e *webEnv) login(t *testing.T, h http.Handler, name, cookie string) string {
	t.Helper()
	w := webSend(h, http.MethodPost, "/login", url.Values{"name": {name}, "password": {webPassword}},
		"Sec-Fetch-Site", "same-origin")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("login of %s: %d %q", name, w.Code, w.Body)
	}
	set := w.Header().Get("Set-Cookie")
	for _, flag := range []string{cookie + "=", "Path=/", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(set, flag) {
			t.Errorf("the session cookie %q lacks %s", set, flag)
		}
	}
	value, _, _ := strings.Cut(set, ";")
	return value
}

// checkCSP fails when an answer lacks the CSP of the web UIs or the CSP allows an unsafe source.
func checkCSP(t *testing.T, name string, w *httptest.ResponseRecorder) {
	t.Helper()
	if csp := w.Header().Get("Content-Security-Policy"); csp != web.CSP || strings.Contains(csp, "unsafe") {
		t.Errorf("%s: Content-Security-Policy %q", name, csp)
	}
}

func TestWebLoginFlow(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		w := webSend(e.user, m, "/", nil)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
			t.Errorf("%s / without a session: %d %q", m, w.Code, w.Header().Get("Location"))
		}
		checkCSP(t, m+" / without a session", w)
	}
	w := webSend(e.user, http.MethodPost, "/login", url.Values{"name": {"alice"}, "password": {"wrong password!!"}},
		"Sec-Fetch-Site", "same-origin")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "wrong user name or password") ||
		!strings.Contains(w.Body.String(), `value="alice"`) || w.Header().Get("Set-Cookie") != "" {
		t.Errorf("a wrong password: %d %v\n%s", w.Code, w.Header(), w.Body)
	}
	checkCSP(t, "a wrong password", w)
	cookie := e.login(t, e.user, "alice", "__Host-mirror_user")
	w = webSend(e.user, http.MethodGet, "/", nil, "Cookie", cookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `<bdi>alice</bdi><span class="role">admin</span>`) {
		t.Errorf("the start page: %d\n%s", w.Code, w.Body)
	}
	checkCSP(t, "the start page", w)
	// The session of the user port is no session of the admin port, under either cookie name.
	_, value, _ := strings.Cut(cookie, "=")
	for _, c := range []string{cookie, "__Host-mirror_admin=" + value} {
		if w := webSend(e.admin, http.MethodGet, "/", nil, "Cookie", c); w.Code != http.StatusSeeOther {
			t.Errorf("a user port session on the admin port (%s): %d", c[:12], w.Code)
		}
	}
	e.logout(t, cookie)
}

// logout logs the session of cookie out on the user port and checks that the session is gone.
func (e *webEnv) logout(t *testing.T, cookie string) {
	t.Helper()
	w := webSend(e.user, http.MethodPost, "/logout", nil, "Cookie", cookie, "Sec-Fetch-Site", "same-origin")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" ||
		!strings.Contains(w.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Errorf("logout: %d %v", w.Code, w.Header())
	}
	if w := webSend(e.user, http.MethodGet, "/", nil, "Cookie", cookie); w.Code != http.StatusSeeOther {
		t.Errorf("the start page after the logout: %d", w.Code)
	}
}

// TestWebCrossOrigin checks the protection of docs/concepts/05-roles-and-auth.md, "Sessions", on the web routes.
func TestWebCrossOrigin(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	cookie := e.login(t, e.user, "dev", "__Host-mirror_user")
	tests := []struct {
		name    string
		target  string
		headers []string
	}{
		{"a login from another site", "/login", []string{"Sec-Fetch-Site", "cross-site"}},
		{"a logout from the other port", "/logout", []string{"Cookie", cookie, "Sec-Fetch-Site", "same-site"}},
		{"a logout with a cookie and neither header", "/logout", []string{"Cookie", cookie}},
		{"a logout from another origin", "/logout", []string{"Cookie", cookie, "Origin", "https://evil.example"}},
	}
	for _, tt := range tests {
		w := webSend(e.user, http.MethodPost, tt.target, url.Values{"name": {"dev"}, "password": {webPassword}},
			tt.headers...)
		if w.Code != http.StatusForbidden || w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s: %d %v", tt.name, w.Code, w.Header())
		}
	}
	if w := webSend(e.user, http.MethodGet, "/", nil, "Cookie", cookie); w.Code != http.StatusOK {
		t.Errorf("the session after the refused logouts: %d", w.Code)
	}
}

func TestWebWaits(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	form := url.Values{"name": {"dev"}, "password": {"wrong password!!"}}
	var w *httptest.ResponseRecorder
	for range 5 {
		w = webSend(e.user, http.MethodPost, "/login", form, "Sec-Fetch-Site", "same-origin")
	}
	body := w.Body.String()
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "30" ||
		!strings.Contains(body, "<bdi>5</bdi> failures; next try in <bdi>30</bdi> s") ||
		!strings.Contains(body, "disabled for <bdi>30</bdi> s") ||
		!strings.Contains(body, " disabled>") {
		t.Errorf("the 5th failure: %d %v\n%s", w.Code, w.Header(), body)
	}
	checkCSP(t, "the 5th failure", w)
}

func TestWebAdminPort(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	w := webSend(e.admin, http.MethodPost, "/login", url.Values{"name": {"dev"}, "password": {webPassword}},
		"Sec-Fetch-Site", "same-origin")
	body := w.Body.String()
	if w.Code != http.StatusForbidden || !strings.Contains(body, "this account has no admin role") ||
		!strings.Contains(body, `href="https://mirror.example:5477/"`) || strings.Contains(body, `name="password"`) {
		t.Errorf("a developer on the admin port: %d\n%s", w.Code, body)
	}
	if body := webSend(e.admin, http.MethodGet, "/login", nil).Body.String(); strings.Contains(body, "break-glass") {
		t.Errorf("the break-glass link without a break-glass admin:\n%s", body)
	}
	secret, err := e.accounts.CreateBreakGlass(context.Background(), operator())
	if err != nil {
		t.Fatal(err)
	}
	if body := webSend(e.admin, http.MethodGet, "/login", nil).Body.String(); !strings.Contains(body,
		`href="/login?form=break-glass"`) {
		t.Errorf("no break-glass link:\n%s", body)
	}
	w = webSend(e.admin, http.MethodPost, "/login", url.Values{"secret": {"not the secret, long enough"}},
		"Sec-Fetch-Site", "same-origin")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `name="secret"`) {
		t.Errorf("a wrong break-glass secret: %d\n%s", w.Code, w.Body)
	}
	w = webSend(e.admin, http.MethodPost, "/login", url.Values{"secret": {secret.Reveal()}},
		"Sec-Fetch-Site", "same-origin")
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Set-Cookie"), "__Host-mirror_admin=") {
		t.Errorf("the break-glass login: %d %v", w.Code, w.Header())
	}
	cookie := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	body = webSend(e.admin, http.MethodGet, "/", nil, "Cookie", cookie).Body.String()
	if !strings.Contains(body, `<span class="label">mirror</span>1.0.0`) || !strings.Contains(body, ">Users</a>") {
		t.Errorf("the dashboard:\n%s", body)
	}
}

func TestWebGerman(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, true)
	w := webSend(e.user, http.MethodGet, "/login", nil, "Accept-Language", "de-AT,en;q=0.5")
	if w.Header().Get("Content-Language") != "de" || !strings.Contains(w.Body.String(), "<h1>Anmelden</h1>") {
		t.Errorf("the German login page: %v\n%s", w.Header(), w.Body)
	}
	w = webSend(e.user, http.MethodPost, "/login", url.Values{"name": {"dev"}, "password": {"wrong password!!"}},
		"Sec-Fetch-Site", "same-origin", "Accept-Language", "de")
	if !strings.Contains(w.Body.String(), "falscher Benutzername oder falsches Passwort") {
		t.Errorf("the German failure:\n%s", w.Body)
	}
	cookie := e.login(t, e.user, "dev", "__Host-mirror_user")
	w = webSend(e.user, http.MethodGet, "/", nil, "Cookie", cookie, "Accept-Language", "de")
	if !strings.Contains(w.Body.String(), ">Ausnahmen</a>") || w.Header().Get("Vary") != "Accept-Language" {
		t.Errorf("the German start page: %v\n%s", w.Header(), w.Body)
	}
}

func TestWebSetupNotDone(t *testing.T) {
	t.Parallel()
	e := newWebEnv(t, false)
	for name, h := range map[string]http.Handler{"user": e.user, "admin": e.admin} {
		w := webSend(h, http.MethodGet, "/login", nil)
		if w.Code != map[string]int{"user": http.StatusOK, "admin": http.StatusServiceUnavailable}[name] || !strings.Contains(w.Body.String(), "no account exists yet") ||
			strings.Contains(w.Body.String(), "<form class") {
			t.Errorf("%s port in setup mode: %d\n%s", name, w.Code, w.Body)
		}
	}
}
