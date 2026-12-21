// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// oidcSite returns the handler of a site whose OIDC steps answer start and back.
func oidcSite(t *testing.T, state LoginState, start, back LoginResult) http.Handler {
	t.Helper()
	e := &siteEnv{state: state, options: func(o *SiteOptions) {
		o.OIDCStart = func(http.ResponseWriter, *http.Request) LoginResult { return start }
		o.OIDCCallback = func(http.ResponseWriter, *http.Request) LoginResult { return back }
	}}
	return e.site(t, false).Handler(http.NewServeMux())
}

func send(h http.Handler, method, target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(method, target, nil)
	r.Header.Set("Accept-Language", "en")
	h.ServeHTTP(w, r)
	return w
}

// TestOIDCSteps checks the answers of the two steps of the OIDC login.
func TestOIDCSteps(t *testing.T) {
	on := LoginState{SetupDone: true, LocalAccounts: true, OIDC: true}
	redirect := LoginResult{Code: LoginRedirect, Status: http.StatusOK,
		Location: "https://idp.example/auth?state=s&code_challenge=c"}
	cases := []struct {
		name        string
		start, back LoginResult
		method      string
		target      string
		status      int
		location    string
		body        string
	}{
		{"start", redirect, LoginResult{}, http.MethodPost, OIDCStartPath, http.StatusOK, "",
			`<meta http-equiv="refresh" content="0; url=https://idp.example/auth?state=s&amp;code_challenge=c">`},
		{"start to a script address", LoginResult{Code: LoginRedirect, Location: "javascript:alert(1)"},
			LoginResult{}, http.MethodPost, OIDCStartPath, http.StatusInternalServerError, "", "cannot start"},
		{"start to a plain http address", LoginResult{Code: LoginRedirect, Location: "http://idp.example/auth"},
			LoginResult{}, http.MethodPost, OIDCStartPath, http.StatusInternalServerError, "", "cannot start"},
		{"start to a relative address", LoginResult{Code: LoginRedirect, Location: "/auth"},
			LoginResult{}, http.MethodPost, OIDCStartPath, http.StatusInternalServerError, "", "cannot start"},
		{"start to an address that does not parse", LoginResult{Code: LoginRedirect, Location: "https://%zz"},
			LoginResult{}, http.MethodPost, OIDCStartPath, http.StatusInternalServerError, "", "cannot start"},
		{"start on a port without OIDC", LoginResult{Code: LoginOIDCOff}, LoginResult{}, http.MethodPost,
			OIDCStartPath, http.StatusNotFound, "", "not found"},
		{"start while OIDC is the only way in", LoginResult{Code: LoginOIDCOnly}, LoginResult{}, http.MethodPost,
			OIDCStartPath, http.StatusServiceUnavailable, "", "login.oidc-only"},
		{"callback", redirect, LoginResult{Code: LoginOK, Next: "/tokens"}, http.MethodGet, OIDCCallbackPath,
			http.StatusOK, "", `<meta http-equiv="refresh" content="0; url=/tokens">`},
		{"callback to a foreign address", redirect, LoginResult{Code: LoginOK, Next: "//evil.example/"},
			http.MethodGet, OIDCCallbackPath, http.StatusOK, "", `content="0; url=/"`},
		{"expired callback", redirect, LoginResult{Code: LoginOIDCExpired}, http.MethodGet, OIDCCallbackPath,
			http.StatusUnauthorized, "", `<span class="label">en:login.oidc-failed</span>en:login.oidc-expired`},
		{"provider down", redirect, LoginResult{Code: LoginOIDCNoAnswer}, http.MethodGet, OIDCCallbackPath,
			http.StatusServiceUnavailable, "", "login.oidc-no-answer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := send(oidcSite(t, on, tc.start, tc.back), tc.method, tc.target)
			if w.Code != tc.status || w.Header().Get("Location") != tc.location {
				t.Errorf("answer %d to %q, want %d to %q", w.Code, w.Header().Get("Location"), tc.status, tc.location)
			}
			contains(t, tc.name, w.Body.String(), []string{tc.body}, nil)
			if w.Code == http.StatusOK && (w.Header().Get("Cache-Control") != "no-store" ||
				w.Header().Get("Referrer-Policy") != "no-referrer") {
				t.Errorf("a page that moves on: %v", w.Header())
			}
		})
	}
}

// TestOIDCButton checks where the button of the OIDC login shows: on the login page with the OIDC login on, with
// or without local accounts, and not after a refusal for a missing admin role or without the steps of the core.
func TestOIDCButton(t *testing.T) {
	noAdmin := LoginResult{Code: LoginNoAdminRole}
	only := LoginState{SetupDone: true, OIDC: true}
	h := oidcSite(t, only, LoginResult{}, noAdmin)
	contains(t, "OIDC only", send(h, http.MethodGet, LoginPath+"?next=/tokens").Body.String(),
		[]string{`action="/login/oidc"`, "login.oidc", `name="next" value="/tokens"`}, []string{`name="password"`})
	contains(t, "no admin role", send(h, http.MethodGet, OIDCCallbackPath).Body.String(), nil,
		[]string{`action="/login/oidc"`})
	plain := (&siteEnv{state: only}).site(t, false).Handler(http.NewServeMux())
	contains(t, "no steps", send(plain, http.MethodGet, LoginPath).Body.String(), nil, []string{"login.oidc"})
	if w := send(plain, http.MethodPost, OIDCStartPath); w.Code != http.StatusNotFound {
		t.Errorf("start without the steps: %d", w.Code)
	}
}
