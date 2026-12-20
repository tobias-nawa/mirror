// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"net/url"
	"strings"
	"testing"
)

const testRedirect = "https://mirror.example.com:8443/login/oidc/callback"

func TestNewLogin(t *testing.T) {
	seen := map[string]bool{}
	for range 20 {
		l := NewLogin()
		for _, s := range []Secret{l.State, l.Nonce, l.Verifier} {
			v := s.Reveal()
			if len(v) != 43 {
				t.Fatalf("length %d, want 43 (RFC 7636 section 4.1)", len(v))
			}
			if _, err := decodeB64(v); err != nil {
				t.Fatal(err)
			}
			if seen[v] {
				t.Fatal("a random value repeated")
			}
			seen[v] = true
		}
	}
}

// TestChallenge uses the example of RFC 7636 Appendix B.
func TestChallenge(t *testing.T) {
	got := challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("challenge %q", got)
	}
}

func TestAuthURL(t *testing.T) {
	l := NewLogin()
	raw, err := AuthURL(testProvider(t), testConfig(), testRedirect, l)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.Host != "login.example.com" || u.Path != "/authorize" {
		t.Fatalf("address %q", raw)
	}
	want := url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid profile email"},
		"state":                 {l.State.Reveal()},
		"nonce":                 {l.Nonce.Reveal()},
		"code_challenge":        {challenge(l.Verifier.Reveal())},
		"code_challenge_method": {"S256"},
	}
	if got := u.Query(); got.Encode() != want.Encode() {
		t.Fatalf("query\n got %s\nwant %s", got.Encode(), want.Encode())
	}
	if strings.Contains(raw, l.Verifier.Reveal()) {
		t.Fatal("the verifier is in the address")
	}
}

func TestAuthURLKeepsEndpointQuery(t *testing.T) {
	p := testProviderFor(t, testConfig(), func(d map[string]any) {
		d["authorization_endpoint"] = "https://login.example.com/authorize?p=b2c_1"
	})
	raw, err := AuthURL(p, testConfig(), testRedirect, NewLogin())
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	if u.Query().Get("p") != "b2c_1" || u.Query().Get("response_type") != "code" {
		t.Fatalf("address %q", raw)
	}
}

func TestAuthURLRefuses(t *testing.T) {
	collide := testProviderFor(t, testConfig(), func(d map[string]any) {
		d["authorization_endpoint"] = "https://login.example.com/authorize?response_type=token"
	})
	broken := testProviderFor(t, testConfig(), func(d map[string]any) {
		d["authorization_endpoint"] = "https://login.example.com/authorize?a=%zz"
	})
	bad := testConfig()
	bad.Scopes = []string{"email"}
	cases := []struct {
		name     string
		p        *Provider
		cfg      Config
		redirect string
		l        Login
		want     string
	}{
		{"parameter in the endpoint", collide, testConfig(), testRedirect, NewLogin(), "already has the parameter response_type"},
		{"unreadable endpoint query", broken, testConfig(), testRedirect, NewLogin(), "cannot be read"},
		{"bad config", testProvider(t), bad, testRedirect, NewLogin(), "openid"},
		{"relative callback", testProvider(t), testConfig(), "/callback", NewLogin(), "absolute"},
		{"callback with a fragment", testProvider(t), testConfig(), testRedirect + "#x", NewLogin(), "fragment"},
		{"callback over ftp", testProvider(t), testConfig(), "ftp://mirror.example.com/cb", NewLogin(), "absolute"},
		{"empty login", testProvider(t), testConfig(), testRedirect, Login{}, "no state"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := AuthURL(tc.p, tc.cfg, tc.redirect, tc.l)
			wantErr(t, err, tc.want)
		})
	}
	if _, err := AuthURL(testProvider(t), testConfig(), "http://127.0.0.1:8080/cb", NewLogin()); err != nil {
		t.Fatalf("plain HTTP callback refused: %v", err)
	}
}

func TestCheckCallback(t *testing.T) {
	l := NewLogin()
	state := url.QueryEscape(l.State.Reveal())
	iss := "&iss=" + url.QueryEscape(testIssuer)
	cases := []struct {
		name  string
		query string
		noIss bool
		want  string
	}{
		{"valid", "code=abc&state=" + state + iss, false, ""},
		{"extra parameter", "code=abc&state=" + state + iss + "&session_state=x", false, ""},
		{"wrong state", "code=abc&state=other" + iss, false, "state of the callback does not match"},
		{"state missing", "code=abc" + iss, false, "state of the callback does not match"},
		{"state twice", "code=abc&state=" + state + "&state=" + state + iss, false, "parameter state more than once"},
		{"code twice", "code=a&code=b&state=" + state + iss, false, "parameter code more than once"},
		{"long name twice", "a%22b=1&a%22b=2&state=" + state + iss, false, "name not shown"},
		{"code missing", "state=" + state + iss, false, "no code"},
		{"code with a control character", "code=a%01b&state=" + state + iss, false, "no code"},
		{"code too long", "code=" + strings.Repeat("a", maxCodeBytes+1) + "&state=" + state + iss, false, "no code"},
		{"iss missing", "code=abc&state=" + state, false, "no iss parameter"},
		{"iss of another provider", "code=abc&state=" + state + "&iss=https%3A%2F%2Fevil.example.com%2F", false, "not the configured issuer"},
		{"iss without trailing slash", "code=abc&state=" + state + "&iss=https%3A%2F%2Flogin.example.com", false, "not the configured issuer"},
		{"iss not advertised", "code=abc&state=" + state + iss, true, "does not advertise"},
		{"no iss, not advertised", "code=abc&state=" + state, true, ""},
		{"error response", "error=access_denied&error_description=Ignore+this&state=" + state + iss, false, "refused the login: access_denied"},
		{"error with a quote", "error=a%22b&state=" + state + iss, false, "refused the login"},
		{"error from another provider", "error=access_denied&state=" + state + "&iss=https%3A%2F%2Fevil.example.com%2F", false, "not the configured issuer"},
		{"error without state", "error=access_denied" + iss, false, "state of the callback"},
		{"bad escape", "code=%zz&state=" + state + iss, false, "cannot be read"},
		{"semicolon", "code=a;b&state=" + state + iss, false, "cannot be read"},
	}
	withIss := testProvider(t)
	withoutIss := testProviderFor(t, testConfig(), func(d map[string]any) {
		delete(d, "authorization_response_iss_parameter_supported")
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := withIss
			if tc.noIss {
				p = withoutIss
			}
			code, err := CheckCallback(p, tc.query, l)
			wantErr(t, err, tc.want)
			if err == nil && code.Reveal() != "abc" {
				t.Fatalf("code %q", code.Reveal())
			}
			if err != nil && strings.Contains(err.Error(), "Ignore") {
				t.Fatal("the error description reached the error")
			}
		})
	}
	if _, err := CheckCallback(withIss, "code=abc", Login{}); err == nil {
		t.Fatal("empty login accepted")
	}
}
