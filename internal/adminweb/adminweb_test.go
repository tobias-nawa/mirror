// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/i18n"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// fakeSessions lets every request through the session check; its login refuses a reader or a developer.
type fakeSessions struct {
	state user.LoginState
	err   error
}

func (f fakeSessions) TryLogin(http.ResponseWriter, *http.Request) user.LoginResult {
	return user.LoginResult{Code: user.LoginNoAdminRole, Status: http.StatusForbidden}
}

// StartOIDC sends the browser to the provider, and FinishOIDC refuses an account without a mapped group.
func (f fakeSessions) StartOIDC(http.ResponseWriter, *http.Request) user.LoginResult {
	return user.LoginResult{Code: user.LoginRedirect, Status: http.StatusSeeOther,
		Location: "https://idp.example.com/auth?state=s"}
}

func (f fakeSessions) FinishOIDC(http.ResponseWriter, *http.Request) user.LoginResult {
	return user.LoginResult{Code: user.LoginOIDCNoRole, Status: http.StatusForbidden}
}

func (f fakeSessions) Logout() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	})
}

func (f fakeSessions) RequireSession(next http.Handler) http.Handler { return next }

func (f fakeSessions) LoginState(context.Context) (user.LoginState, error) { return f.state, f.err }

func (f fakeSessions) SetupDone(context.Context) (bool, error) { return f.state.SetupDone, f.err }

func (f fakeSessions) SetLanguage(context.Context, string) error { return errors.New("no audit log") }

func catalog(t *testing.T) *i18n.Catalog {
	t.Helper()
	c, err := i18n.LoadEmbedded(func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func handler(t *testing.T, role string, state user.LoginState) http.Handler {
	t.Helper()
	h, err := Handler(Options{Sessions: fakeSessions{state: state}, Text: catalog(t), Version: "0.4.0",
		UserWebURL: "https://mirror.example:5477/", Viewer: func(context.Context) (user.Viewer, bool) {
			return user.Viewer{Name: "bob", Role: role}, true
		}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

var ready = user.LoginState{SetupDone: true, LocalAccounts: true, BreakGlass: true}

func send(h http.Handler, method, target, lang string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	if lang != "" {
		r.Header.Set("Accept-Language", lang)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRoutes(t *testing.T) {
	h := handler(t, "admin", ready)
	tests := []struct {
		method, target string
		status         int
		want           string
	}{
		{"GET", "/login", http.StatusOK, `href="/login?form=break-glass">Break-glass</a>`},
		{"GET", "/login?form=break-glass", http.StatusOK, "each attempt: alert"},
		{"POST", "/login", http.StatusForbidden, `<a class="next" href="https://mirror.example:5477/">User web UI</a>`},
		{"POST", "/logout", http.StatusSeeOther, ""},
		{"GET", "/", http.StatusOK, `<span class="label">mirror</span>0.4.0`},
		{"GET", "/static/htmx.min.js", http.StatusOK, "htmx"},
		{"GET", "/users", http.StatusNotFound, "not found"},
		{"GET", "/setup", http.StatusNotFound, "not found"},
		{"POST", "/account/language?language=de", http.StatusBadRequest, "unknown language"},
	}
	for _, tt := range tests {
		w := send(h, tt.method, tt.target, "")
		if w.Code != tt.status || !strings.Contains(w.Body.String(), tt.want) {
			t.Errorf("%s %s: %d %q", tt.method, tt.target, w.Code, w.Body)
		}
		if csp := w.Header().Get("Content-Security-Policy"); csp != web.CSP || strings.Contains(csp, "unsafe") {
			t.Errorf("%s %s: Content-Security-Policy %q", tt.method, tt.target, csp)
		}
	}
	if body := send(h, "GET", "/", "").Body.String(); !strings.Contains(body, "<title>mirror admin</title>") ||
		!strings.Contains(body, `<a href="/" aria-current="page">Dashboard</a>`) {
		t.Errorf("dashboard:\n%s", body)
	}
}

func TestNavigation(t *testing.T) {
	all := []string{"Dashboard", "Mirrors", "Exemptions", "Quarantine", "Audit log", "Tokens", "Storage", "Users",
		"Security"}
	for role, want := range map[string][]string{
		"admin":          all,
		"security-admin": {"Dashboard", "Mirrors", "Exemptions", "Quarantine", "Audit log", "Tokens", "Storage", "Security"},
	} {
		body := send(handler(t, role, ready), "GET", "/", "").Body.String()
		nav := body[strings.Index(body, "<nav>"):strings.Index(body, "</nav>")]
		if got := strings.Count(nav, "<a "); got != len(want) {
			t.Errorf("%s: %d entries, want %v:\n%s", role, got, want, nav)
		}
		for _, s := range want {
			if !strings.Contains(nav, ">"+s+"</a>") {
				t.Errorf("%s: no %q in\n%s", role, s, nav)
			}
		}
	}
}

func TestGerman(t *testing.T) {
	body := send(handler(t, "admin", ready), "GET", "/", "de").Body.String()
	for _, want := range []string{`<html lang="de">`, ">&Uuml;bersicht</a>", ">Quarant&auml;ne</a>", ">Abmelden</button>"} {
		if !strings.Contains(strings.NewReplacer("\u00dc", "&Uuml;", "\u00e4", "&auml;").Replace(body), want) {
			t.Errorf("German dashboard lacks %q:\n%s", want, body)
		}
	}
	body = send(handler(t, "admin", ready), "GET", "/login?form=break-glass", "de").Body.String()
	if !strings.Contains(body, ">Geheimnis</label>") || !strings.Contains(body, "jeder Versuch: Alarm") {
		t.Errorf("German break-glass form:\n%s", body)
	}
}

// TestSetupNotDone checks that every path of the admin port but the static files shows "Setup not done" while no
// user exists.
func TestSetupNotDone(t *testing.T) {
	h := handler(t, "admin", user.LoginState{LocalAccounts: true})
	for _, target := range []string{"/login", "/", "/users"} {
		w := send(h, "GET", target, "")
		if body := w.Body.String(); w.Code != http.StatusServiceUnavailable || !strings.Contains(body, "Setup not done") ||
			strings.Contains(body, "<form") {
			t.Errorf("setup mode, %s: %d\n%s", target, w.Code, body)
		}
	}
	if w := send(h, "POST", "/logout", ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("setup mode, POST /logout: %d", w.Code)
	}
	if w := send(h, "GET", "/static/mirror.css", ""); w.Code != http.StatusOK {
		t.Errorf("setup mode, a static file: %d", w.Code)
	}
}

func TestHandlerErrors(t *testing.T) {
	if _, err := Handler(Options{}); err == nil {
		t.Error("no sessions: no error")
	}
	h, err := Handler(Options{Sessions: fakeSessions{err: errors.New("closed")}, Text: catalog(t)})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/", "/login"} {
		if w := send(h, "GET", target, ""); w.Code != http.StatusServiceUnavailable ||
			!strings.Contains(w.Body.String(), "cannot check the login now") {
			t.Errorf("an unreadable login state, %s: %d %q", target, w.Code, w.Body)
		}
	}
	h, err = Handler(Options{Sessions: fakeSessions{state: ready}, Text: catalog(t)})
	if err != nil {
		t.Fatal(err)
	}
	if w := send(h, "GET", "/", ""); w.Code != http.StatusInternalServerError {
		t.Errorf("a dashboard without a person: %d", w.Code)
	}
}
