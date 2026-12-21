// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func postTo(h http.Handler, target string, form url.Values) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept-Language", "en")
	h.ServeHTTP(w, r)
	return w
}

// TestLanguageForm checks POST /account/language: a known choice is stored and goes back to a local path, an
// unknown one gets 400, and a failed write 503, each with a page and the way back.
func TestLanguageForm(t *testing.T) {
	e := &siteEnv{state: LoginState{SetupDone: true}, viewer: &Viewer{Name: "carol", Role: "developer"}}
	h := e.site(t, false).Handler(http.NewServeMux())
	for _, c := range []struct {
		choice, back, want string
	}{
		{"de", "/mirrors", "/mirrors"},
		{"browser", "//evil.example", "/"},
		{"en", "", "/"},
	} {
		w := postTo(h, LanguagePath, url.Values{"language": {c.choice}, "back": {c.back}})
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != c.want || e.chosen != c.choice {
			t.Errorf("%s back to %q: %d %q, stored %q", c.choice, c.back, w.Code, w.Header().Get("Location"),
				e.chosen)
		}
		checkSecure(t, c.choice, w.Header())
	}
	e.chosen = ""
	for _, choice := range []string{"fr", "DE", "", "de-AT"} {
		w := postTo(h, LanguagePath, url.Values{"language": {choice}, "back": {"/mirrors"}})
		if w.Code != http.StatusBadRequest || e.chosen != "" {
			t.Errorf("%q: %d, stored %q", choice, w.Code, e.chosen)
		}
		contains(t, choice, w.Body.String(), []string{"en:common.language-unknown", `href="/mirrors"`,
			`name="back" value="/mirrors"`}, nil)
	}
	e.setErr = errors.New("no audit log")
	w := postTo(h, LanguagePath, url.Values{"language": {"de"}})
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("a failed write: %d", w.Code)
	}
	contains(t, "failed write", w.Body.String(), []string{"en:common.not-saved code=<bdi>audit-unavailable</bdi>"},
		[]string{"no audit log"})
	big := url.Values{"language": {"de"}, "back": {strings.Repeat("/a", maxLanguageForm)}}
	if w := postTo(h, LanguagePath, big); w.Code != http.StatusBadRequest {
		t.Errorf("a form over the limit: %d", w.Code)
	}
}

// TestLanguageMenu checks the menu of a page: browser first, then each language by its own name, the choice of
// the user selected, and the path of the page as the way back.
func TestLanguageMenu(t *testing.T) {
	for chosen, selected := range map[string]string{
		"":   `<option value="browser" selected>`,
		"de": `<option value="de" lang="de" selected>name-de</option>`,
	} {
		e := &siteEnv{viewer: &Viewer{Name: "carol", Role: "developer", Language: chosen}}
		w := get(e.site(t, false).Page("home", nil), "/")
		contains(t, chosen, w.Body.String(), []string{selected, `action="/account/language"`,
			`<input type="hidden" name="back" value="/">`, "en:common.menu.language", "en:common.save",
			`<option value="en" lang="en">name-en</option>`}, nil)
		if strings.Count(w.Body.String(), " selected") != 1 {
			t.Errorf("%q: not one entry selected", chosen)
		}
	}
}

// TestSiteHandler checks the shared routes, the 404 of every other path, and the setup gate of the admin port.
func TestSiteHandler(t *testing.T) {
	e := &siteEnv{state: LoginState{SetupDone: true, LocalAccounts: true}}
	for _, admin := range []bool{false, true} {
		h := e.site(t, admin).Handler(http.NewServeMux())
		for target, status := range map[string]int{"/login": 200, "/static/mirror.css": 200, "/nothing": 404} {
			if w := get(h, target); w.Code != status {
				t.Errorf("admin %v, GET %s: %d, want %d", admin, target, w.Code, status)
			}
		}
		if w := postTo(h, "/logout", nil); w.Code != http.StatusTeapot {
			t.Errorf("admin %v, POST /logout: %d", admin, w.Code)
		}
	}
	e.state = LoginState{LocalAccounts: true}
	user := e.site(t, false).Handler(http.NewServeMux())
	if w := get(user, "/login"); w.Code != http.StatusOK {
		t.Errorf("the user port in setup mode: %d", w.Code)
	}
	admin := e.site(t, true).Handler(http.NewServeMux())
	for _, target := range []string{"/", "/login", "/nothing"} {
		w := get(admin, target)
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("the admin port in setup mode, %s: %d", target, w.Code)
		}
		checkSecure(t, target, w.Header())
		contains(t, target, w.Body.String(), []string{"en:login.setup-not-done"}, []string{"<form"})
	}
	if w := get(admin, "/static/mirror.css"); w.Code != http.StatusOK {
		t.Errorf("a static file in setup mode: %d", w.Code)
	}
	e.err = errors.New("closed")
	if w := get(admin, "/"); w.Code != http.StatusServiceUnavailable ||
		!strings.Contains(w.Body.String(), "en:login.unavailable") {
		t.Errorf("an unreadable state: %d %q", w.Code, w.Body)
	}
}
