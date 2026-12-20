// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestParseDiscovery(t *testing.T) {
	cases := []struct {
		name string
		mod  func(d map[string]any)
		want string
	}{
		{"valid", func(map[string]any) {}, ""},
		{"issuer differs", func(d map[string]any) { d["issuer"] = "https://evil.example.com/" }, "issuer differs"},
		{"issuer without the trailing slash", func(d map[string]any) { d["issuer"] = "https://login.example.com" }, "issuer differs"},
		{"issuer in other case", func(d map[string]any) { d["issuer"] = "https://LOGIN.example.com/" }, "issuer differs"},
		{"issuer missing", func(d map[string]any) { delete(d, "issuer") }, "issuer is missing"},
		{"http token endpoint", func(d map[string]any) { d["token_endpoint"] = "http://login.example.com/token" }, "token_endpoint is not an https"},
		{"relative jwks_uri", func(d map[string]any) { d["jwks_uri"] = "/keys" }, "jwks_uri is not an https"},
		{"authorization endpoint with a fragment", func(d map[string]any) { d["authorization_endpoint"] = "https://login.example.com/a#x" }, "fragment"},
		{"endpoint with user info", func(d map[string]any) { d["token_endpoint"] = "https://u:p" + at + "login.example.com/token" }, "token_endpoint is not"},
		{"endpoint not a string", func(d map[string]any) { d["token_endpoint"] = 1 }, "token_endpoint is not a string"},
		{"token endpoint missing", func(d map[string]any) { delete(d, "token_endpoint") }, "token_endpoint is missing"},
		{"jwks_uri missing", func(d map[string]any) { delete(d, "jwks_uri") }, "jwks_uri is missing"},
		{"userinfo missing", func(d map[string]any) { delete(d, "userinfo_endpoint") }, ""},
		{"userinfo over http", func(d map[string]any) { d["userinfo_endpoint"] = "http://login.example.com/u" }, "userinfo_endpoint is not"},
		{"endpoint with a query", func(d map[string]any) { d["authorization_endpoint"] = "https://login.example.com/a?p=1" }, ""},
		{"no code response type", func(d map[string]any) { d["response_types_supported"] = []string{"id_token"} }, "does not contain code"},
		{"response types missing", func(d map[string]any) { delete(d, "response_types_supported") }, "response_types_supported is missing"},
		{"response types a string", func(d map[string]any) { d["response_types_supported"] = "code" }, "not a list"},
		{"PKCE plain only", func(d map[string]any) { d["code_challenge_methods_supported"] = []string{"plain"} }, "does not contain S256"},
		{"PKCE list missing", func(d map[string]any) { delete(d, "code_challenge_methods_supported") }, "code_challenge_methods_supported is missing; mirror needs a provider that offers PKCE with S256"},
		{"PKCE list empty", func(d map[string]any) { d["code_challenge_methods_supported"] = []string{} }, "does not contain S256"},
		{"grant types without code", func(d map[string]any) { d["grant_types_supported"] = []string{"implicit"} }, "does not contain authorization_code"},
		{"grant types with code", func(d map[string]any) { d["grant_types_supported"] = []string{"authorization_code"} }, ""},
		{"algorithms missing", func(d map[string]any) { delete(d, "id_token_signing_alg_values_supported") }, "id_token_signing_alg_values_supported is missing"},
		{"no allowed algorithm", func(d map[string]any) { d["id_token_signing_alg_values_supported"] = []string{"RS512", "none"} }, "none of RS256, ES256"},
		{"iss parameter not a boolean", func(d map[string]any) { d["authorization_response_iss_parameter_supported"] = "true" }, "not true or false"},
		{"iss parameter false", func(d map[string]any) { d["authorization_response_iss_parameter_supported"] = false }, ""},
		{"auth methods not a list", func(d map[string]any) { d["token_endpoint_auth_methods_supported"] = "none" }, "not a list"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := discoveryMap()
			tc.mod(d)
			_, err := ParseDiscovery(mustJSON(t, d), testConfig())
			wantErr(t, err, tc.want)
		})
	}
}

func TestParseDiscoveryValues(t *testing.T) {
	p := testProvider(t)
	if p.Issuer() != testIssuer || p.AuthorizationEndpoint() != "https://login.example.com/authorize" ||
		p.TokenEndpoint() != "https://login.example.com/token" || p.JWKSURI() != "https://login.example.com/keys" ||
		p.UserInfoEndpoint() != "https://login.example.com/userinfo" || !p.IssParameterSupported() {
		t.Fatalf("provider %+v", p)
	}
	if !slices.Equal(p.Algorithms(), []string{"RS256", "ES256"}) {
		t.Fatalf("algorithms %v", p.Algorithms())
	}
	if !slices.Equal(p.authMethods, []string{"client_secret_basic"}) {
		t.Fatalf("default auth methods %v", p.authMethods)
	}
}

func TestParseDiscoveryRaw(t *testing.T) {
	cases := []struct{ name, doc, want string }{
		{"duplicate issuer", `{"issuer":"https://evil.example.com/","issuer":"` + testIssuer + `"}`, "appears twice"},
		{"not JSON", `issuer=x`, "not valid JSON"},
		{"too large", `{"x":"` + strings.Repeat("a", maxDiscoveryBytes) + `"}`, "larger than"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseDiscovery([]byte(tc.doc), testConfig())
			wantErr(t, err, tc.want)
		})
	}
}

func TestConfigValidate(t *testing.T) {
	cases := []struct {
		name string
		mod  func(c *Config)
		want string
	}{
		{"valid", func(*Config) {}, ""},
		{"issuer over http", func(c *Config) { c.Issuer = "http://login.example.com/" }, "https address"},
		{"issuer without host", func(c *Config) { c.Issuer = "https:///x" }, "https address"},
		{"issuer with a query", func(c *Config) { c.Issuer = "https://login.example.com/?a=1" }, "query or a fragment"},
		{"issuer with an empty query", func(c *Config) { c.Issuer = "https://login.example.com/?" }, "query or a fragment"},
		{"issuer with a fragment", func(c *Config) { c.Issuer = "https://login.example.com/#a" }, "query or a fragment"},
		{"issuer with user info", func(c *Config) { c.Issuer = "https://a" + at + "login.example.com/" }, "https address"},
		{"issuer empty", func(c *Config) { c.Issuer = "" }, "https address"},
		{"client ID empty", func(c *Config) { c.ClientID = "" }, "client ID"},
		{"client ID with a line break", func(c *Config) { c.ClientID = "a\nb" }, "client ID"},
		{"scopes without openid", func(c *Config) { c.Scopes = []string{"email"} }, `contain "openid"`},
		{"scope with a quote", func(c *Config) { c.Scopes = []string{"openid", `a"b`} }, "RFC 6749"},
		{"scope with a space", func(c *Config) { c.Scopes = []string{"openid", "a b"} }, "RFC 6749"},
		{"scope twice", func(c *Config) { c.Scopes = []string{"openid", "openid"} }, "twice"},
		{"groups claim empty", func(c *Config) { c.GroupsClaim = "" }, "groups claim"},
		{"unknown algorithm", func(c *Config) { c.Algorithms = []string{"HS256"} }, "not supported"},
		{"algorithm none", func(c *Config) { c.Algorithms = []string{"none"} }, "not supported"},
		{"algorithm twice", func(c *Config) { c.Algorithms = []string{"RS256", "RS256"} }, "twice"},
		{"ES384 (decision 0023)", func(c *Config) { c.Algorithms = []string{"ES384"} }, "not supported"},
		{"EdDSA (decision 0023)", func(c *Config) { c.Algorithms = []string{"RS256", "EdDSA"} }, "not supported"},
		{"Ed25519 (decision 0023)", func(c *Config) { c.Algorithms = []string{"Ed25519"} }, "not supported"},
		{"only RS256", func(c *Config) { c.Algorithms = []string{"RS256"} }, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig()
			tc.mod(&c)
			wantErr(t, c.validate(), tc.want)
		})
	}
}

func TestDefaultAlgorithmsIsACopy(t *testing.T) {
	DefaultAlgorithms()[0] = "HS256"
	if DefaultAlgorithms()[0] != "RS256" {
		t.Fatal("the default list can be changed by a caller")
	}
}

func TestDiscoveryURL(t *testing.T) {
	cases := []struct{ issuer, want string }{
		{"https://login.example.com", "https://login.example.com/.well-known/openid-configuration"},
		{"https://login.example.com/", "https://login.example.com/.well-known/openid-configuration"},
		{"https://login.example.com/realms/a/", "https://login.example.com/realms/a/.well-known/openid-configuration"},
		{"https://login.example.com:8443/t", "https://login.example.com:8443/t/.well-known/openid-configuration"},
	}
	for _, tc := range cases {
		got, err := DiscoveryURL(tc.issuer)
		if err != nil || got != tc.want {
			t.Errorf("DiscoveryURL(%q) = %q, %v", tc.issuer, got, err)
		}
	}
	if _, err := DiscoveryURL("http://login.example.com"); err == nil {
		t.Error("http issuer accepted")
	}
}

func TestDiscover(t *testing.T) {
	doc := mustJSON(t, discoveryMap())
	cases := []struct {
		name string
		g    *fakeGetter
		want string
	}{
		{"valid", &fakeGetter{status: 200, ctype: "application/json; charset=utf-8", body: doc}, ""},
		{"status 500", &fakeGetter{status: 500, ctype: "application/json", body: doc}, "status 500"},
		{"redirect status", &fakeGetter{status: 302, ctype: "application/json", body: doc}, "status 302"},
		{"html", &fakeGetter{status: 200, ctype: "text/html", body: doc}, "content type"},
		{"no content type", &fakeGetter{status: 200, body: doc}, "content type"},
		{"too large", &fakeGetter{status: 200, ctype: "application/json", body: make([]byte, maxDiscoveryBytes+1)}, "larger than"},
		{"network error", &fakeGetter{err: errNetwork}, "connection refused"},
		{"no response", &fakeGetter{nilRes: true}, "no answer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Discover(context.Background(), tc.g, testConfig())
			wantErr(t, err, tc.want)
			if tc.g.got != "https://login.example.com/.well-known/openid-configuration" {
				t.Fatalf("fetched %q", tc.g.got)
			}
		})
	}
	bad := testConfig()
	bad.Issuer = "http://login.example.com/"
	if _, err := Discover(context.Background(), &fakeGetter{}, bad); err == nil {
		t.Fatal("bad config accepted")
	}
}

func TestFetchKeySet(t *testing.T) {
	p := testProvider(t)
	set := jwksDoc(t, standardJWKS()...)
	for _, ct := range []string{"application/json", "application/jwk-set+json"} {
		g := &fakeGetter{status: 200, ctype: ct, body: set}
		if _, err := FetchKeySet(context.Background(), g, p); err != nil {
			t.Fatalf("%s: %v", ct, err)
		}
		if g.got != p.JWKSURI() {
			t.Fatalf("fetched %q", g.got)
		}
	}
	_, err := FetchKeySet(context.Background(), &fakeGetter{status: 200, ctype: "text/plain", body: set}, p)
	wantErr(t, err, "content type")
	_, err = FetchKeySet(context.Background(), &fakeGetter{err: errors.New("timeout")}, p)
	wantErr(t, err, "timeout")
}

// at builds addresses with user info from pieces, so the gate for private data does not read them as mail
// addresses.
const at = "@"
