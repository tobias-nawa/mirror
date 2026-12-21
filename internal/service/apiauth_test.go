// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/auth/oidc"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestBearerOrBasic(t *testing.T) {
	for name, c := range map[string]struct {
		in            []string
		want          string
		present, okay bool
	}{
		"none":            {nil, "", false, false},
		"bearer":          {[]string{"Bearer abc-._~+/=="}, "abc-._~+/==", true, true},
		"lower case":      {[]string{"bearer abc"}, "abc", true, true},
		"padding only":    {[]string{"Bearer =="}, "==", true, false},
		"bad character":   {[]string{"Bearer a!b"}, "a!b", true, false},
		"empty bearer":    {[]string{"Bearer "}, "", true, false},
		"no scheme":       {[]string{"abc"}, "", true, false},
		"other scheme":    {[]string{"Token abc"}, "", true, false},
		"two headers":     {[]string{"Bearer a", "Bearer b"}, "", true, false},
		"basic":           {[]string{"Basic " + b64("u:p:q")}, "p:q", true, true},
		"basic no colon":  {[]string{"Basic " + b64("up")}, "", true, false},
		"basic empty":     {[]string{"Basic " + b64("u:")}, "", true, false},
		"basic control":   {[]string{"Basic " + b64("u\x01:p")}, "", true, false},
		"basic delete":    {[]string{"Basic " + b64("u:p\x7f")}, "", true, false},
		"basic not b64":   {[]string{"Basic !!"}, "", true, false},
		"trailing spaces": {[]string{"Bearer abc  "}, "abc", true, true},
	} {
		got, present, ok := bearerOrBasic(c.in)
		if present != c.present || ok != c.okay || (ok && got != c.want) {
			t.Errorf("%s: %q %v %v", name, got, present, ok)
		}
	}
}

// FuzzBearerOrBasic reads any header without a panic. A bearer token it accepts is token68 (RFC 9110, section
// 11.2), so it has no space; a Basic password it accepts is the text after the first colon of the decoded
// credentials, may hold spaces, and has no control character.
func FuzzBearerOrBasic(f *testing.F) {
	for _, s := range []string{"Bearer abc", "Basic " + b64("u:p"), "bearer  x==", "Basic", "Bearer a b",
		"Basic " + b64("u:a b:c"), "Basic " + b64("u:\x01")} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, h string) {
		tok, present, ok := bearerOrBasic([]string{h})
		if !present {
			t.Fatalf("%q is not present", h)
		}
		if !ok {
			return
		}
		scheme, cred, _ := strings.Cut(h, " ")
		cred = strings.Trim(cred, " ")
		control := strings.ContainsFunc(tok, func(r rune) bool { return r < 0x20 || r == 0x7f })
		switch {
		case strings.EqualFold(scheme, "Bearer"):
			if tok != cred || !isToken68(tok) || strings.ContainsAny(tok, " \t") || control {
				t.Errorf("%q gave the bearer token %q", h, tok)
			}
		case strings.EqualFold(scheme, "Basic"):
			raw, err := base64.StdEncoding.DecodeString(cred)
			_, pass, _ := strings.Cut(string(raw), ":")
			if err != nil || tok == "" || tok != pass || control {
				t.Errorf("%q gave the password %q", h, tok)
			}
		default:
			t.Errorf("%q is accepted with the scheme %q", h, scheme)
		}
	})
}

func TestHasSessionCookie(t *testing.T) {
	for _, n := range sessionCookies {
		if !hasSessionCookie([]string{"a", n}) {
			t.Errorf("%s is not seen", n)
		}
	}
	if hasSessionCookie([]string{"mirror_other", "__Host-mirror"}) {
		t.Error("another cookie counts as a session")
	}
}

func TestProblems(t *testing.T) {
	codes := ProblemCodes()
	if len(codes) != 34 {
		t.Errorf("%d codes, want the 34 of docs/concepts/08-api.md", len(codes))
	}
	for _, c := range codes {
		p := NewProblem(c, "d")
		if p.Status() < 400 || p.Title() == "" || !strings.HasSuffix(p.Type(), "#"+c) || p.Error() != c+": d" {
			t.Errorf("%s: %d %q %q", c, p.Status(), p.Title(), p.Type())
		}
	}
	unknown := NewProblem("made-up", "d")
	if unknown.Status() != http.StatusInternalServerError || unknown.Title() == "" ||
		!strings.HasSuffix(unknown.Type(), "#internal") {
		t.Errorf("an unknown code: %d %q %q", unknown.Status(), unknown.Title(), unknown.Type())
	}
	p := &Problem{Code: ProblemInvalidRequest}
	for i := range 150 {
		p.Errors = append(p.Errors, FieldError{Pointer: fmt.Sprint(i)})
	}
	if len(p.FieldErrors()) != 100 {
		t.Errorf("%d field errors, want 100", len(p.FieldErrors()))
	}
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"problem":      {fmt.Errorf("wrapped: %w", NewProblem(ProblemNotFound, "x")), ProblemNotFound},
		"unknown code": {unknown, ProblemInternal},
		"deadline":     {context.DeadlineExceeded, ProblemUnavailable},
		"other":        {errors.New("x"), ProblemInternal},
	} {
		if got := AsProblem(c.err).Code; got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// fakeOIDC is an OIDC login that answers a start and a callback with fixed results.
type fakeOIDC struct {
	startErr error
	id       auth.OIDCIdentity
	err      error
	// cookie is the value of the login cookie that the last callback got.
	cookie string
}

const fakeProvider = "https://idp.example/auth?state=s"

func (f *fakeOIDC) Start(_ context.Context, _ auth.Origin, callback, next string) (auth.OIDCCookie, string, error) {
	if f.startErr != nil {
		return auth.OIDCCookie{}, "", f.startErr
	}
	return oidc.NewSecret("login-" + next), fakeProvider, nil
}

func (f *fakeOIDC) Callback(_ context.Context, _ auth.Port, cookie, _, _ string) (auth.OIDCIdentity, error) {
	f.cookie = cookie
	return f.id, f.err
}

// oidcWeb returns the user and the admin port of e with the OIDC login of f.
func oidcWeb(t *testing.T, e *webEnv, f *fakeOIDC) (user, admin *Web) {
	t.Helper()
	var err error
	if user, err = NewWeb(e.m, WebOptions{Port: auth.UserPort, API: e.api, OIDC: f,
		Callback: "https://mirror.example/login/oidc/callback"}); err != nil {
		t.Fatal(err)
	}
	if admin, err = NewWeb(e.m, WebOptions{Port: auth.AdminPort, API: e.api, OIDC: f,
		Callback: "https://admin.example/login/oidc/callback"}); err != nil {
		t.Fatal(err)
	}
	return user, admin
}

func oidcStart(w *Web, r *http.Request) (LoginResult, *httptest.ResponseRecorder) {
	rec := httptest.NewRecorder()
	return w.StartOIDC(rec, r), rec
}

// TestStartOIDC checks the start of an OIDC login: the login cookie and the provider on success, and every refusal.
func TestStartOIDC(t *testing.T) {
	e := newWebEnv(t, false)
	f := &fakeOIDC{}
	user, _ := oidcWeb(t, e, f)
	res, rec := oidcStart(user, webRequest(http.MethodPost, OIDCStartPath, "192.0.2.1", url.Values{"next": {"/tokens"}}))
	c := rec.Result().Cookies()
	if res.Code != LoginRedirect || res.Location != fakeProvider || len(c) != 1 ||
		c[0].Name != "__Host-mirror_user_oidc" || c[0].Value != "login-/tokens" || !c[0].HttpOnly || !c[0].Secure ||
		c[0].SameSite != http.SameSiteLaxMode || c[0].MaxAge != oidcCookieAge || c[0].Path != "/" {
		t.Errorf("a start: %+v %+v", res, c)
	}
	withToken := webRequest(http.MethodPost, OIDCStartPath, "192.0.2.1", url.Values{})
	withToken.Header.Set("Authorization", "Bearer x")
	cases := []struct {
		name string
		w    *Web
		r    *http.Request
		err  error
		code LoginCode
	}{
		{"no OIDC", e.user, webRequest(http.MethodPost, OIDCStartPath, "192.0.2.1", url.Values{}), nil, LoginOIDCOff},
		{"a token", user, withToken, nil, LoginToken},
		{"no address", user, webRequest(http.MethodPost, OIDCStartPath, "", url.Values{}), nil, LoginUnavailable},
		{"a form over the limit", user, webRequest(http.MethodPost, OIDCStartPath, "192.0.2.1",
			url.Values{"next": {strings.Repeat("x", maxLoginForm)}}), nil, LoginFormUnreadable},
		{"provider down", user, webRequest(http.MethodPost, OIDCStartPath, "192.0.2.1", url.Values{}),
			auth.ErrOIDCProviderDown, LoginOIDCNoAnswer},
		{"too many logins", user, webRequest(http.MethodPost, OIDCStartPath, "192.0.2.1", url.Values{}),
			auth.ErrTooManyLogins, LoginUnavailable},
		{"other error", user, webRequest(http.MethodPost, OIDCStartPath, "192.0.2.1", url.Values{}),
			errors.New("broken"), LoginUnavailable},
	}
	for _, tc := range cases {
		f.startErr = tc.err
		if res, rec := oidcStart(tc.w, tc.r); res.Code != tc.code || len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s: %+v %v", tc.name, res, rec.Result().Cookies())
		}
	}
	if n := countEntries(t, e, "login.fail"); n != 1 {
		t.Errorf("%d login.fail entries, want 1 for the provider that did not answer", n)
	}
}

// TestStartOIDCRefusesState checks that no OIDC login starts before the setup, while OIDC would be the only way in,
// or from a locked address.
func TestStartOIDCRefusesState(t *testing.T) {
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	empty := &webEnv{t: t, m: m, log: log, api: webAPI(t, st, m, log)}
	user, _ := oidcWeb(t, empty, &fakeOIDC{})
	if res, _ := oidcStart(user, webRequest(http.MethodPost, OIDCStartPath, "192.0.2.1", url.Values{})); res.Code !=
		LoginOIDCOff {
		t.Errorf("before the setup: %+v", res)
	}
	e := newWebEnv(t, false)
	user, _ = oidcWeb(t, e, &fakeOIDC{})
	s := *e.api.settings.Load()
	s.Auth.LocalAccounts = false
	e.api.settings.Store(&s)
	if res, _ := oidcStart(user, webRequest(http.MethodPost, OIDCStartPath, "192.0.2.1", url.Values{})); res.Code !=
		LoginOIDCOnly || res.Status != http.StatusServiceUnavailable {
		t.Errorf("OIDC as the only way in: %+v", res)
	}
	for range failLimit {
		e.api.lock.fail(netip.MustParseAddr("192.0.2.9"), e.api.now())
	}
	res, rec := oidcStart(user, webRequest(http.MethodPost, OIDCStartPath, "192.0.2.9", url.Values{}))
	if res.Code != LoginAddressLocked || rec.Header().Get("Retry-After") == "" {
		t.Errorf("a locked address: %+v", res)
	}
}

func countEntries(t *testing.T, e *webEnv, kind string) int {
	t.Helper()
	n := 0
	for _, en := range allEntries(t, e.log) {
		if string(en.Kind) == kind {
			n++
		}
	}
	return n
}

// TestFinishOIDC checks the callback: a session and the way back on success, and the code of every refusal. The
// login cookie is cleared whatever the result.
func TestFinishOIDC(t *testing.T) {
	e := newWebEnv(t, true)
	f := &fakeOIDC{}
	user, admin := oidcWeb(t, e, f)
	ok := auth.OIDCIdentity{Issuer: "https://idp.example/", Subject: "s-1", PreferredUsername: "olga",
		Role: auth.Developer, Next: "/tokens"}
	cases := []struct {
		name   string
		w      *Web
		id     auth.OIDCIdentity
		err    error
		code   LoginCode
		status int
	}{
		{"success", user, ok, nil, LoginOK, http.StatusSeeOther},
		{"provider down", user, ok, auth.ErrOIDCProviderDown, LoginOIDCNoAnswer, http.StatusServiceUnavailable},
		{"no role", user, ok, auth.ErrNoRole, LoginOIDCNoRole, http.StatusForbidden},
		{"no admin role", admin, ok, auth.ErrNoAdminRole, LoginNoAdminRole, http.StatusForbidden},
		{"expired", user, ok, auth.ErrOIDCLogin, LoginOIDCExpired, http.StatusUnauthorized},
		{"refused", user, ok, fmt.Errorf("%w: nonce", oidc.ErrIDToken), LoginOIDCRefused, http.StatusUnauthorized},
		{"developer on the admin port", admin, ok, nil, LoginNoAdminRole, http.StatusForbidden},
		{"unknown role", user, auth.OIDCIdentity{Issuer: "i", Subject: "s"}, nil, LoginUnavailable,
			http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		f.id, f.err, f.cookie = tc.id, tc.err, ""
		r := webRequest(http.MethodGet, OIDCCallbackPath+"?code=c&state=s", "192.0.2.1", nil)
		r.Header.Set("Cookie", tc.w.oidcCookie+"=login-a; other=b")
		rec := httptest.NewRecorder()
		res := tc.w.FinishOIDC(rec, r)
		if res.Code != tc.code || res.Status != tc.status || f.cookie != "login-a" {
			t.Errorf("%s: %+v, cookie %q", tc.name, res, f.cookie)
		}
		if !cleared(rec, tc.w.oidcCookie) {
			t.Errorf("%s: the login cookie is not cleared: %v", tc.name, rec.Result().Cookies())
		}
		if tc.code == LoginOK && (res.Next != "/tokens" || len(rec.Result().Cookies()) != 2) {
			t.Errorf("%s: %+v %v", tc.name, res, rec.Result().Cookies())
		}
	}
	// Every refusal but the unknown role writes one: the provider, no role, no admin role twice, expired, refused.
	if n := countEntries(t, e, "login.fail"); n != 6 {
		t.Errorf("%d login.fail entries, want 6", n)
	}
}

func cleared(rec *httptest.ResponseRecorder, name string) bool {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name && c.MaxAge < 0 {
			return true
		}
	}
	return false
}

// TestOIDCRemovesLastAdmin checks that an OIDC login may take the admin role from the last enabled admin, and that
// it then raises last-admin-removed with its user.change entry. While another admin exists, it raises nothing.
func TestOIDCRemovesLastAdmin(t *testing.T) {
	_, m, al, _ := breakGlassWebs(t)
	ctx := context.Background()
	alice, err := m.CreateUser(ctx, operator("root"), auth.NewUser{Name: "alice", Role: auth.Admin,
		Password: testPassword})
	if err != nil {
		t.Fatal(err)
	}
	from := auth.Origin{Port: auth.AdminPort, Address: netip.MustParseAddr("192.0.2.1")}
	login := func(role auth.Role) {
		t.Helper()
		id := auth.OIDCIdentity{Issuer: "https://idp.example/", Subject: "s-1", PreferredUsername: "olga", Role: role}
		if _, _, err := m.LoginOIDC(ctx, from, id, ""); err != nil && !errors.Is(err, auth.ErrNoAdminRole) {
			t.Fatal(err)
		}
	}
	login(auth.Admin)
	login(auth.Developer)
	if n := len(activeOf(t, al)[codeLastAdminRemoved]); n != 0 {
		t.Fatalf("%d alerts while alice is admin", n)
	}
	login(auth.Admin)
	if err := m.SetDisabled(ctx, operator("root"), alice, true); err != nil {
		t.Fatal(err)
	}
	login(auth.SecurityAdmin)
	got := activeOf(t, al)[codeLastAdminRemoved]
	if len(got) != 1 || got[0].EntrySeq == 0 || strings.Contains(fmt.Sprint(got[0]), "olga") {
		t.Fatalf("last-admin-removed alerts: %+v", got)
	}
}
