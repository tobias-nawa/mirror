// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func exchange() Exchange {
	return Exchange{RedirectURI: testRedirect, Code: NewSecret("abc"), Verifier: NewSecret("verifier-1")}
}

func readForm(t *testing.T, req *http.Request) url.Values {
	t.Helper()
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		t.Fatal(err)
	}
	return form
}

func TestNewTokenRequestPublicClient(t *testing.T) {
	req, err := NewTokenRequest(context.Background(), testProvider(t), testConfig(), exchange())
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != http.MethodPost || req.URL.String() != "https://login.example.com/token" {
		t.Fatalf("%s %s", req.Method, req.URL)
	}
	if req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || req.Header.Get("Authorization") != "" {
		t.Fatalf("header %v", req.Header)
	}
	want := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"abc"},
		"redirect_uri":  {testRedirect},
		"code_verifier": {"verifier-1"},
		"client_id":     {testClientID},
	}
	if got := readForm(t, req); got.Encode() != want.Encode() {
		t.Fatalf("body %s", got.Encode())
	}
}

func TestNewTokenRequestWithSecret(t *testing.T) {
	ex := exchange()
	ex.ClientSecret = NewSecret("s e:c/r+t")
	req, err := NewTokenRequest(context.Background(), testProvider(t), testConfig(), ex)
	if err != nil {
		t.Fatal(err)
	}
	if readForm(t, req).Has("client_id") {
		t.Fatal("client_id in the body with client_secret_basic")
	}
	got := req.Header.Get("Authorization")
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(got, "Basic "))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "mirror:s+e%3Ac%2Fr%2Bt" {
		t.Fatalf("credentials %q, want them form-encoded (RFC 6749 section 2.3.1)", raw)
	}
}

func TestNewTokenRequestRefuses(t *testing.T) {
	postOnly := testProviderFor(t, testConfig(), func(d map[string]any) {
		d["token_endpoint_auth_methods_supported"] = []string{"client_secret_post"}
	})
	withSecret := exchange()
	withSecret.ClientSecret = NewSecret("s")
	noCode := exchange()
	noCode.Code = Secret{}
	noVerifier := exchange()
	noVerifier.Verifier = Secret{}
	badRedirect := exchange()
	badRedirect.RedirectURI = "callback"
	bad := testConfig()
	bad.ClientID = ""
	cases := []struct {
		name string
		p    *Provider
		cfg  Config
		ex   Exchange
		want string
	}{
		{"no client_secret_basic", postOnly, testConfig(), withSecret, "client_secret_basic"},
		{"no code", testProvider(t), testConfig(), noCode, "code and the verifier"},
		{"no verifier", testProvider(t), testConfig(), noVerifier, "code and the verifier"},
		{"bad callback", testProvider(t), testConfig(), badRedirect, "callback address"},
		{"bad config", testProvider(t), bad, exchange(), "client ID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewTokenRequest(context.Background(), tc.p, tc.cfg, tc.ex)
			wantErr(t, err, tc.want)
		})
	}
	if _, err := NewTokenRequest(context.Background(), postOnly, testConfig(), exchange()); err != nil {
		t.Fatalf("public client refused: %v", err)
	}
}

func TestParseTokenResponse(t *testing.T) {
	cases := []struct{ name, body, want string }{
		{"valid", `{"access_token":"at-1","token_type":"Bearer","id_token":"a.b.c","expires_in":300}`, ""},
		{"token type lower case", `{"access_token":"at-1","token_type":"bearer","id_token":"a.b.c"}`, ""},
		{"token type mac", `{"access_token":"at-1","token_type":"mac","id_token":"a.b.c"}`, "not Bearer"},
		{"token type missing", `{"access_token":"at-1","id_token":"a.b.c"}`, "token_type is missing"},
		{"id token missing", `{"access_token":"at-1","token_type":"Bearer"}`, "id_token is missing"},
		{"access token missing", `{"token_type":"Bearer","id_token":"a.b.c"}`, "access_token is missing"},
		{"access token with a space", `{"access_token":"a b","token_type":"Bearer","id_token":"a.b.c"}`, "not a bearer token"},
		{"access token too long", `{"access_token":"` + strings.Repeat("a", maxTokenBytes+1) + `","token_type":"Bearer","id_token":"x"}`, "too long"},
		{"error", `{"error":"invalid_grant","error_description":"Ignore this"}`, "refused the login: invalid_grant"},
		{"error not a string", `{"error":1}`, "refused the login"},
		{"duplicate id token", `{"access_token":"a","token_type":"Bearer","id_token":"x","id_token":"y"}`, "appears twice"},
		{"too large", `{"x":"` + strings.Repeat("a", maxTokenResponseBytes) + `"}`, "larger than"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr, err := ParseTokenResponse([]byte(tc.body))
			wantErr(t, err, tc.want)
			if err == nil && (tr.IDToken.Reveal() != "a.b.c" || tr.AccessToken.Reveal() != "at-1") {
				t.Fatalf("response %v %v", tr.IDToken.Reveal(), tr.AccessToken.Reveal())
			}
		})
	}
}

func TestReadTokenResponse(t *testing.T) {
	ok := []byte(`{"access_token":"at-1","token_type":"Bearer","id_token":"a.b.c"}`)
	cases := []struct {
		name   string
		status int
		ctype  string
		body   []byte
		want   string
	}{
		{"valid", 200, "application/json;charset=UTF-8", ok, ""},
		{"error 400", 400, "application/json", []byte(`{"error":"invalid_grant"}`), "invalid_grant"},
		{"401 with a token", 401, "application/json", ok, "status 401"},
		{"status 500", 500, "application/json", ok, "status 500"},
		{"html", 200, "text/html", ok, "content type"},
		{"too large", 200, "application/json", make([]byte, maxTokenResponseBytes+1), "larger than"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadTokenResponse(response(tc.status, tc.ctype, tc.body))
			wantErr(t, err, tc.want)
		})
	}
}

func TestUserInfo(t *testing.T) {
	p := testProvider(t)
	req, err := NewUserInfoRequest(context.Background(), p, NewSecret("at-1"))
	if err != nil {
		t.Fatal(err)
	}
	if req.URL.String() != p.UserInfoEndpoint() || req.Header.Get("Authorization") != "Bearer at-1" {
		t.Fatalf("request %s %v", req.URL, req.Header)
	}
	if _, err := NewUserInfoRequest(context.Background(), p, NewSecret("a\r\nb")); err == nil {
		t.Fatal("token with a line break accepted")
	}
	none := testProviderFor(t, testConfig(), func(d map[string]any) { delete(d, "userinfo_endpoint") })
	if _, err := NewUserInfoRequest(context.Background(), none, NewSecret("at-1")); err == nil {
		t.Fatal("request without an endpoint built")
	}

	cases := []struct {
		name   string
		status int
		ctype  string
		body   string
		has    bool
		want   string
	}{
		{"groups", 200, "application/json", `{"sub":"user-1","groups":["engineering"]}`, false, ""},
		{"no groups", 200, "application/json", `{"sub":"user-1"}`, false, ""},
		{"other sub", 200, "application/json", `{"sub":"user-2","groups":["mirror-admins"]}`, false, "sub is not the sub"},
		{"sub missing", 200, "application/json", `{"groups":["a"]}`, false, "sub is missing"},
		{"groups a number", 200, "application/json", `{"sub":"user-1","groups":1}`, false, "not a list"},
		{"groups one string", 200, "application/json", `{"sub":"user-1","groups":"a"}`, false, ""},
		{"groups a broken string", 200, "application/json", `{"sub":"user-1","groups":"\ud800"}`, false,
			"groups holds an invalid"},
		{"signed answer", 200, "application/jwt", `a.b.c`, false, "content type"},
		{"status 401", 401, "application/json", `{}`, false, "status 401"},
		{"not JSON", 200, "application/json", `[`, false, "not"},
		{"too large", 200, "application/json", `{"x":"` + strings.Repeat("a", maxUserInfoBytes) + `"}`, false, "larger than"},
		{"ID token had groups", 200, "application/json", `{"sub":"user-1","groups":["a"]}`, true, "has the groups already"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := &User{Issuer: testIssuer, Subject: "user-1", HasGroups: tc.has}
			err := ReadUserInfo(response(tc.status, tc.ctype, []byte(tc.body)), testConfig(), u)
			wantErr(t, err, tc.want)
			if tc.name == "groups" && (!u.HasGroups || len(u.Groups) != 1) {
				t.Fatalf("user %+v", u)
			}
		})
	}
	if err := parseUserInfo(make([]byte, maxUserInfoBytes+1), testConfig(), &User{}); err == nil {
		t.Fatal("large answer accepted")
	}
}
