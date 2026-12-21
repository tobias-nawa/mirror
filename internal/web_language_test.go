// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/i18n"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// TestWebLanguageChoice checks the language menu on a real core: every language of the UI is a row of the table
// user_languages, a choice decides the pages of both ports over the header, and browser gives the header back.
func TestWebLanguageChoice(t *testing.T) {
	e := newWebEnv(t, true)
	cookie := e.login(t, e.user, "alice", "__Host-mirror_user")
	choose := func(h http.Handler, cookie, choice, back string) *http.Response {
		w := webSend(h, http.MethodPost, web.LanguagePath, url.Values{"language": {choice}, "back": {back}},
			"Cookie", cookie, "Sec-Fetch-Site", "same-origin")
		return w.Result()
	}
	for _, tag := range i18n.Tags() {
		if r := choose(e.user, cookie, tag.String(), "/"); r.StatusCode != http.StatusSeeOther {
			t.Errorf("%s: %d; the table user_languages lacks a language of the UI", tag, r.StatusCode)
		}
	}
	if r := choose(e.user, cookie, "de", "//evil.example"); r.StatusCode != http.StatusSeeOther ||
		r.Header.Get("Location") != "/" {
		t.Errorf("de back to another host: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	w := webSend(e.user, http.MethodGet, "/", nil, "Cookie", cookie, "Accept-Language", "en")
	if w.Header().Get("Content-Language") != "de" || w.Header().Get("Vary") != "" ||
		!strings.Contains(w.Body.String(), ">Abmelden</button>") {
		t.Errorf("the user port after de: %v\n%s", w.Header(), w.Body)
	}
	admin := e.login(t, e.admin, "alice", "__Host-mirror_admin")
	if w := webSend(e.admin, http.MethodGet, "/", nil, "Cookie", admin); w.Header().Get("Content-Language") != "de" {
		t.Errorf("the admin port after de on the user port: %v", w.Header())
	}
	if r := choose(e.admin, admin, "fr", "/"); r.StatusCode != http.StatusBadRequest {
		t.Errorf("fr: %d", r.StatusCode)
	}
	if r := choose(e.admin, admin, user.LanguageBrowser, "/"); r.StatusCode != http.StatusSeeOther {
		t.Errorf("browser: %d", r.StatusCode)
	}
	w = webSend(e.user, http.MethodGet, "/", nil, "Cookie", cookie, "Accept-Language", "en")
	if w.Header().Get("Content-Language") != "en" || w.Header().Get("Vary") != "Accept-Language" {
		t.Errorf("after browser: %v", w.Header())
	}
	if w := webSend(e.user, http.MethodPost, web.LanguagePath, url.Values{"language": {"de"}},
		"Sec-Fetch-Site", "same-origin"); w.Code != http.StatusUnauthorized {
		t.Errorf("a choice without a session: %d", w.Code)
	}
}

// TestWebReturnPath checks that the login page keeps the path it came from and that the login goes back to a local
// path only. The session check puts the path into the query (internal/service, TestLoginReturnPath); today the
// start page is the only page.
func TestWebReturnPath(t *testing.T) {
	e := newWebEnv(t, true)
	page := webSend(e.user, http.MethodGet, "/login?next=%2Fexemptions", nil)
	if !strings.Contains(page.Body.String(), `<input type="hidden" name="next" value="/exemptions">`) {
		t.Errorf("the login page lacks the return path:\n%s", page.Body)
	}
	for next, want := range map[string]string{"/exemptions": "/exemptions", "//evil.example": "/",
		"/\\evil.example": "/", "https://evil.example/": "/"} {
		w := webSend(e.user, http.MethodPost, "/login", url.Values{"name": {"dev"}, "password": {webPassword},
			"next": {next}}, "Sec-Fetch-Site", "same-origin")
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
			t.Errorf("next %q: %d %q, want %q", next, w.Code, w.Header().Get("Location"), want)
		}
	}
}

// TestWebLoginCodesAgree checks that the web UIs know every code of a login of the core.
func TestWebLoginCodesAgree(t *testing.T) {
	known := map[string]bool{web.LoginOK: true, web.LoginWrong: true, web.LoginWait: true,
		web.LoginNoAdminRole: true, web.LoginUnknownRole: true, web.LoginAddressLocked: true,
		web.LoginUnavailable: true, web.LoginFormUnreadable: true, web.LoginToken: true, web.LoginRedirect: true,
		web.LoginOIDCOff: true, web.LoginOIDCOnly: true, web.LoginOIDCNoAnswer: true, web.LoginOIDCNoRole: true,
		web.LoginOIDCExpired: true, web.LoginOIDCRefused: true}
	for _, c := range user.LoginCodes() {
		if !known[string(c)] {
			t.Errorf("the core has the login code %q, which internal/web does not know", c)
		}
		delete(known, string(c))
	}
	if len(known) != 0 {
		t.Errorf("internal/web knows codes the core does not have: %v", known)
	}
	if web.OIDCStartPath != user.OIDCStartPath || web.OIDCCallbackPath != user.OIDCCallbackPath {
		t.Errorf("the paths of the OIDC login differ between internal/web and the core")
	}
	if web.LanguageBrowser != user.LanguageBrowser {
		t.Errorf("browser is %q in internal/web and %q in the core", web.LanguageBrowser, user.LanguageBrowser)
	}
}
