// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userweb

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

// fakeSessions lets every request through the session check and logs nobody in.
type fakeSessions struct {
	state  user.LoginState
	err    error
	chosen *string
}

func (f fakeSessions) TryLogin(http.ResponseWriter, *http.Request) user.LoginResult {
	return user.LoginResult{Code: user.LoginWrong, Status: http.StatusUnauthorized}
}

// StartOIDC sends the browser to the provider, and FinishOIDC refuses an account without a mapped group.
func (f fakeSessions) StartOIDC(http.ResponseWriter, *http.Request) user.LoginResult {
	return user.LoginResult{Code: user.LoginRedirect, Status: http.StatusOK,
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

func (f fakeSessions) SetLanguage(_ context.Context, choice string) error {
	if f.chosen != nil {
		*f.chosen = choice
	}
	return nil
}

func catalog(t *testing.T) *i18n.Catalog {
	t.Helper()
	c, err := i18n.LoadEmbedded(func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func handler(t *testing.T, role string) http.Handler {
	t.Helper()
	h, err := Handler(Options{Sessions: fakeSessions{state: user.LoginState{SetupDone: true, LocalAccounts: true,
		BreakGlass: true}}, Text: catalog(t), Viewer: func(context.Context) (user.Viewer, bool) {
		return user.Viewer{Name: "carol", Role: role}, true
	}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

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
	h := handler(t, "developer")
	tests := []struct {
		method, target string
		status         int
		want           string
	}{
		{"GET", "/login", http.StatusOK, "<h1>Log in</h1>"},
		{"POST", "/login", http.StatusUnauthorized, "wrong user name or password"},
		{"POST", "/account/language", http.StatusBadRequest, "unknown language"},
		{"POST", "/logout", http.StatusSeeOther, ""},
		{"GET", "/", http.StatusOK, `<a class="brand" href="/">mirror</a>`},
		{"HEAD", "/", http.StatusOK, ""},
		{"GET", "/static/htmx.min.js", http.StatusOK, "htmx"},
		{"GET", "/static/mirror.css", http.StatusOK, "--danger"},
		{"GET", "/mirrors", http.StatusNotFound, "not found"},
		{"GET", "/api/v1/me", http.StatusNotFound, "not found"},
		{"POST", "/", http.StatusNotFound, ""},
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
	// The login page of the user port has no break-glass form.
	if w := send(h, "GET", "/login?form=break-glass", ""); strings.Contains(w.Body.String(), "secret") {
		t.Errorf("break-glass on the user port:\n%s", w.Body)
	}
}

func TestNavigation(t *testing.T) {
	for role, want := range map[string][]string{
		"reader":    {"Mirrors", "Tokens", "Client setup"},
		"developer": {"Mirrors", "Exemptions", "Tokens", "Client setup"},
		"admin":     {"Mirrors", "Exemptions", "Tokens", "Client setup"},
	} {
		body := send(handler(t, role), "GET", "/", "").Body.String()
		nav := body[strings.Index(body, "<nav>"):strings.Index(body, "</nav>")]
		if got := strings.Count(nav, "<a "); got != len(want) {
			t.Errorf("%s: %d entries, want %v:\n%s", role, got, want, nav)
		}
		for _, s := range want {
			if !strings.Contains(nav, ">"+s+"</a>") {
				t.Errorf("%s: no %q in\n%s", role, s, nav)
			}
		}
		if !strings.Contains(body, `<bdi>carol</bdi><span class="role">`+role+`</span>`) {
			t.Errorf("%s: no user in the header", role)
		}
	}
}

func TestGerman(t *testing.T) {
	w := send(handler(t, "developer"), "GET", "/login", "de-DE,de;q=0.9,en;q=0.8")
	body := w.Body.String()
	if w.Header().Get("Content-Language") != "de" || w.Header().Get("Vary") != "Accept-Language" ||
		!strings.Contains(body, `<html lang="de">`) || !strings.Contains(body, "<h1>Anmelden</h1>") ||
		!strings.Contains(body, ">Benutzername</label>") {
		t.Errorf("German: %v\n%s", w.Header(), body)
	}
	body = send(handler(t, "developer"), "GET", "/", "de").Body.String()
	if !strings.Contains(body, ">Ausnahmen</a>") || !strings.Contains(body, ">Abmelden</button>") {
		t.Errorf("German start page:\n%s", body)
	}
}

func TestHandlerErrors(t *testing.T) {
	if _, err := Handler(Options{}); err == nil {
		t.Error("no sessions: no error")
	}
	h, err := Handler(Options{Sessions: fakeSessions{}, Text: catalog(t)})
	if err != nil {
		t.Fatal(err)
	}
	// Without a session check in front, the start page has no person and refuses.
	if w := send(h, "GET", "/", ""); w.Code != http.StatusInternalServerError {
		t.Errorf("a start page without a person: %d", w.Code)
	}
	e := errors.New("x")
	if _, err := state(fakeSessions{err: e})(context.Background()); !errors.Is(err, e) {
		t.Errorf("state: %v", err)
	}
}

// TestLanguageChoice checks that the choice of the user record decides the language of a page over the header, and
// that the menu stores a choice.
func TestLanguageChoice(t *testing.T) {
	var chosen string
	h, err := Handler(Options{Sessions: fakeSessions{state: user.LoginState{SetupDone: true}, chosen: &chosen},
		Text: catalog(t), Viewer: func(context.Context) (user.Viewer, bool) {
			return user.Viewer{Name: "carol", Role: "developer", Language: "de"}, true
		}})
	if err != nil {
		t.Fatal(err)
	}
	w := send(h, "GET", "/", "en")
	if w.Header().Get("Content-Language") != "de" || w.Header().Get("Vary") != "" ||
		!strings.Contains(w.Body.String(), `<option value="de" lang="de" selected>Deutsch</option>`) {
		t.Errorf("a stored choice: %v\n%s", w.Header(), w.Body)
	}
	r := httptest.NewRequest("POST", "/account/language", strings.NewReader("language=browser&back=%2F"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" || chosen != "browser" {
		t.Errorf("a choice: %d %v, stored %q", w.Code, w.Header(), chosen)
	}
}

// TestOIDCLogin checks the button of the OIDC login, the start that sends the browser to the provider, and a
// refused callback that shows its line on the login page.
func TestOIDCLogin(t *testing.T) {
	for _, on := range []bool{true, false} {
		h, err := Handler(Options{Sessions: fakeSessions{state: user.LoginState{SetupDone: true, LocalAccounts: true,
			OIDC: on}}, Text: catalog(t)})
		if err != nil {
			t.Fatal(err)
		}
		page := send(h, http.MethodGet, "/login", "en")
		if got := strings.Contains(page.Body.String(), "Log in with OIDC"); got != on {
			t.Errorf("OIDC %v: the button shows: %v", on, got)
		}
		start := send(h, http.MethodPost, user.OIDCStartPath, "en")
		if start.Code != http.StatusOK ||
			!strings.Contains(start.Body.String(), `content="0; url=https://idp.example.com/auth?state=s"`) {
			t.Errorf("start: %d %s", start.Code, start.Body.String())
		}
		back := send(h, http.MethodGet, user.OIDCCallbackPath+"?code=c&state=s", "en")
		if back.Code != http.StatusForbidden || !strings.Contains(back.Body.String(), "no role for this account") {
			t.Errorf("callback: %d %s", back.Code, back.Body.String())
		}
	}
}
