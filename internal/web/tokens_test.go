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
	"time"
)

// errRefused is the error of a refused call in the fake core; refusal answers it with 409 and its text.
var errRefused = errors.New("refused <by> the core")

func refusal(err error) (int, string) { return http.StatusConflict, err.Error() }

func tokenSite(t *testing.T, core TokenCore) http.Handler {
	t.Helper()
	e := &siteEnv{state: LoginState{SetupDone: true}, viewer: &Viewer{Name: "carol", Role: "developer"}}
	s := e.site(t, false)
	mux := http.NewServeMux()
	s.Tokens(mux, core)
	return s.Handler(mux)
}

func postForm(h http.Handler, target string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept-Language", "en")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// tokenCase is one request to the token pages and what its answer holds.
type tokenCase struct {
	name, target string
	form         url.Values
	status       int
	texts        []string
}

func (c tokenCase) run(t *testing.T, h http.Handler) {
	t.Helper()
	var w *httptest.ResponseRecorder
	if c.form != nil {
		w = postForm(h, c.target, c.form)
	} else {
		w = get(h, c.target)
	}
	if w.Code != c.status {
		t.Errorf("%s: %d, want %d\n%s", c.name, w.Code, c.status, w.Body)
		return
	}
	for _, s := range c.texts {
		if !strings.Contains(w.Body.String(), s) {
			t.Errorf("%s: the page lacks %q\n%s", c.name, s, w.Body)
		}
	}
}

func TestTokenPages(t *testing.T) {
	var got TokenInput
	expires := time.Date(2027, 3, 10, 12, 0, 0, 0, time.UTC)
	lists := TokenLists{Own: []TokenRow{{ID: "k7", Name: "build-box", Kind: "pull", Rotate: true, Revoke: true,
		Scope: []string{"npm-main", "go-main"}, Expires: expires}}, CreatePerson: true}
	core := TokenCore{
		Lists: func(*http.Request) (TokenLists, error) { return lists, nil },
		Form: func(_ *http.Request, machine bool) TokenForm {
			return TokenForm{Pull: !machine, Scopes: []string{"packages.read"}, Mirrors: []string{"npm-main"},
				Lifetime: 90 * 24 * time.Hour, Max: 365 * 24 * time.Hour}
		},
		Create: func(_ *http.Request, in TokenInput) (IssuedToken, error) {
			got = in
			if in.Name == "refused" {
				return IssuedToken{}, errRefused
			}
			return IssuedToken{Value: "mirror_pull_value", ID: "k8", Name: in.Name, Kind: in.Kind, Expires: expires}, nil
		},
		Rotate:  func(*http.Request, string) (IssuedToken, error) { return IssuedToken{}, errRefused },
		Revoke:  func(*http.Request, string) error { return errRefused },
		Refusal: refusal,
	}
	h := tokenSite(t, core)
	named := url.Values{"name": {" ci "}, "kind": {"pull"}, "mirrors": {"named"}, "mirror": {"npm-main"},
		"scope": {"packages.read"}, "days": {"30"}}
	cases := []tokenCase{
		{"the list", "/tokens", nil, http.StatusOK, []string{"en:tokens.mine count=<bdi>1</bdi>",
			"npm-main, go-main", `name="back" value="/tokens"`}},
		{"the form", "/tokens/new", nil, http.StatusOK, []string{`name="days" value="90"`, `value="pull" checked`}},
		{"the form of a machine token", "/tokens/new?machine=1", nil, http.StatusOK, []string{`value="api" checked`}},
		{"a new token", "/tokens", named, http.StatusOK, []string{"mirror_pull_value"}},
		{"a refused token", "/tokens", url.Values{"name": {"refused"}, "kind": {"api"}, "scope": {"packages.read"},
			"days": {"30"}}, http.StatusConflict, []string{"reason=<bdi>refused &lt;by&gt; the core</bdi>",
			`value="packages.read" checked`}},
		{"no days", "/tokens", url.Values{"name": {"x"}}, http.StatusBadRequest, []string{"tokens.days-invalid"}},
		{"0 days", "/tokens", url.Values{"days": {"0"}}, http.StatusBadRequest, []string{"tokens.days-invalid"}},
		{"days that are no number", "/tokens", url.Values{"days": {"x"}}, http.StatusBadRequest, nil},
		{"days over the most", "/tokens", url.Values{"name": {"x"}, "days": {"366"}}, http.StatusBadRequest,
			[]string{"en:tokens.days-over max=<bdi>365</bdi>"}},
		{"days past a duration", "/tokens", url.Values{"name": {"x"}, "days": {"9223372036854775807"}},
			http.StatusBadRequest, []string{"tokens.days-over"}},
		{"a refused rotation", "/tokens/k7/rotate", url.Values{}, http.StatusConflict, []string{"tokens.not-rotated"}},
		{"a refused revocation", "/tokens/k7/revoke", url.Values{}, http.StatusConflict,
			[]string{"tokens.not-revoked"}},
		{"the confirmation", "/tokens/k7/revoke", nil, http.StatusOK, []string{"build-box"}},
		{"the confirmation of no token", "/tokens/k9/revoke", nil, http.StatusNotFound, nil},
		{"a large form", "/tokens", url.Values{"name": {strings.Repeat("x", maxForm)}}, http.StatusBadRequest, nil},
	}
	for _, c := range cases {
		c.run(t, h)
	}
	postForm(h, "/tokens", named)
	if got.Name != "ci" || !got.Named || len(got.Mirrors) != 1 || got.Scopes != nil || got.Lifetime != 30*24*time.Hour {
		t.Errorf("the input of a new token: %+v", got)
	}
	postForm(h, "/tokens", url.Values{"name": {"ci"}, "kind": {"pull"}, "mirror": {"npm-main"}, "days": {"1"}})
	if got.Named || got.Mirrors != nil {
		t.Errorf("mirrors without named: %+v", got)
	}
	if n := maxDays(0); n != 106751 || time.Duration(n)*24*time.Hour <= 0 {
		t.Errorf("the most days without a maximum: %d", n)
	}
}

func TestTokenPagesSucceed(t *testing.T) {
	issued := IssuedToken{Value: "v", ID: "k8", Name: "laptop", Kind: "pull", OldWorksUntil: time.Now()}
	core := TokenCore{
		Lists:   func(*http.Request) (TokenLists, error) { return TokenLists{}, errRefused },
		Form:    func(*http.Request, bool) TokenForm { return TokenForm{} },
		Rotate:  func(*http.Request, string) (IssuedToken, error) { return issued, nil },
		Revoke:  func(*http.Request, string) error { return nil },
		Refusal: refusal,
	}
	h := tokenSite(t, core)
	if w := postForm(h, "/tokens/k7/rotate", nil); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), "tokens.old-token") {
		t.Errorf("a rotation: %d\n%s", w.Code, w.Body)
	}
	if w := postForm(h, "/tokens/k7/revoke", nil); w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != TokensPath || w.Header().Get("Content-Security-Policy") != CSP {
		t.Errorf("a revocation: %d %v", w.Code, w.Header())
	}
	for _, target := range []string{"/tokens", "/tokens/k7/revoke"} {
		if w := get(h, target); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "common.cannot-read") {
			t.Errorf("%s that cannot be read: %d\n%s", target, w.Code, w.Body)
		}
	}
}

func TestSection(t *testing.T) {
	for in, want := range map[string]string{"": "/", "/": "/", "tokens": "/", "/tokens": "/tokens",
		"/tokens/new": "/tokens", "/exemptions/requests/7": "/exemptions"} {
		if got := Section(in); got != want {
			t.Errorf("Section(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTemplateFuncs(t *testing.T) {
	f := funcs(fakeText{"en"})
	at := time.Date(2026, 12, 18, 21, 5, 9, 0, time.FixedZone("x", 3600))
	tests := []struct {
		name string
		got  any
		want any
	}{
		{"date", f["date"].(func(time.Time) string)(at), "2026-12-18"},
		{"minute", f["minute"].(func(time.Time) string)(at), "2026-12-18 20:05"},
		{"second", f["second"].(func(time.Time) string)(at), "2026-12-18 20:05:09"},
		{"join", f["join"].(func([]string) string)([]string{"a", "b"}), "a, b"},
		{"has", f["has"].(func([]string, string) bool)([]string{"a"}, "a"), true},
		{"days", f["days"].(func(time.Duration) string)(49 * time.Hour), "2"},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %v, want %v", tt.name, tt.got, tt.want)
		}
	}
}
