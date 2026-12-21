// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
)

// TestConfigRefusesEmptyScope checks that an empty scope is refused: RFC 6749 section 3.3 allows no scope-token of
// length zero, and it would add a stray space to the scope parameter.
func TestConfigRefusesEmptyScope(t *testing.T) {
	c := testConfig()
	c.Scopes = []string{"openid", ""}
	wantErr(t, c.validate(), "RFC 6749")
}

// TestParseDiscoveryRefuses checks the refusals of a discovery document that TestParseDiscovery does not reach:
// a config that is not valid, and an algorithm list of the wrong type.
func TestParseDiscoveryRefuses(t *testing.T) {
	bad := testConfig()
	bad.ClientID = ""
	_, err := ParseDiscovery(mustJSON(t, discoveryMap()), bad)
	wantErr(t, err, "client ID")

	d := discoveryMap()
	d["id_token_signing_alg_values_supported"] = "RS256"
	_, err = ParseDiscovery(mustJSON(t, d), testConfig())
	wantErr(t, err, "id_token_signing_alg_values_supported is not a list")
}

// brokenBodyGetter answers with status 200 and a body that fails while it is read, as a connection that drops.
type brokenBodyGetter struct{}

var errDropped = errors.New("connection reset")

func (brokenBodyGetter) Get(context.Context, string) (*http.Response, error) {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(iotest.ErrReader(errDropped))}, nil
}

// TestDiscoverBodyFails checks that a body that fails while it is read is refused with the cause, never parsed in
// part.
func TestDiscoverBodyFails(t *testing.T) {
	_, err := Discover(context.Background(), brokenBodyGetter{}, testConfig())
	wantErr(t, err, "reading the answer")
	if !errors.Is(err, errDropped) {
		t.Errorf("error %v does not wrap the cause", err)
	}
}

// TestParseObjectUnclosed checks that an object without its closing brace, or closed with a bracket, is refused.
func TestParseObjectUnclosed(t *testing.T) {
	for _, data := range []string{`{`, ` { `, `{]`, `{"a":1]`} {
		if _, err := parseObject([]byte(data)); err == nil || !strings.Contains(err.Error(), "not valid JSON") {
			t.Errorf("parseObject(%q) = %v, want not valid JSON", data, err)
		}
	}
}

// TestMemberReadersRefuseBrokenRaw checks that the member readers refuse a raw value that is not valid JSON on their
// own, without relying on parseObject having checked it.
func TestMemberReadersRefuseBrokenRaw(t *testing.T) {
	obj := object{"s": json.RawMessage(`"open`), "l": json.RawMessage(`["a",`)}
	if _, ok, err := obj.str("s"); !ok || err == nil || !strings.Contains(err.Error(), "is not a string") {
		t.Errorf("str of an open string: %v, %v", ok, err)
	}
	if _, ok, err := obj.strList("l"); !ok || err == nil || !strings.Contains(err.Error(), "not a list of strings") {
		t.Errorf("strList of an open list: %v, %v", ok, err)
	}
}

// TestVerifyClaimTypes checks claims of the wrong type that TestVerifyClaims does not list.
func TestVerifyClaimTypes(t *testing.T) {
	cases := []struct {
		name string
		mod  func(c map[string]any)
		want string
	}{
		{"aud an empty string", func(c map[string]any) { c["aud"] = "" }, "aud is missing"},
		{"iat a string", func(c map[string]any) { c["iat"] = "now" }, "iat is not a number"},
	}
	v := testVerifier(t, testConfig())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validClaims()
			tc.mod(c)
			_, err := v.Verify(NewSecret(signed(t, "RS256", "rsa", keysOnce().rsa, c, nil)), testNonce, Secret{})
			wantErr(t, err, tc.want)
		})
	}
}

// TestVerifyES256SignatureLength checks that an ES256 signature that is not R and S of 32 bytes each is refused
// before it is checked (RFC 7518 section 3.4).
func TestVerifyES256SignatureLength(t *testing.T) {
	v := testVerifier(t, testConfig())
	tok := signed(t, "ES256", "p256", keysOnce().p256, validClaims(), nil)
	cut := strings.LastIndexByte(tok, '.')
	sig, err := b64URL.DecodeString(tok[cut+1:])
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range [][]byte{sig[:len(sig)-1], append(sig, 0)} {
		_, err := v.Verify(NewSecret(tok[:cut+1]+b64(s)), testNonce, Secret{})
		wantErr(t, err, "signature does not match")
	}
}

// TestParseKeySetECWithoutX checks that an EC key without x is ignored with the reason.
func TestParseKeySetECWithoutX(t *testing.T) {
	k := keysOnce()
	set, err := ParseKeySet(jwksDoc(t, with(ecJWK("x", &k.p256.PublicKey), "x", nil), rsaJWK("good", &k.rsa2.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	_, err = set.lookup("x", true, "ES256")
	wantErr(t, err, "x is missing")
}

// TestParseTokenResponsePaddingOnly checks that an access token of only padding is refused: RFC 6750 section 2.1
// needs at least one character before the padding.
func TestParseTokenResponsePaddingOnly(t *testing.T) {
	_, err := ParseTokenResponse([]byte(`{"access_token":"==","token_type":"Bearer","id_token":"a.b.c"}`))
	wantErr(t, err, "not a bearer token")
}
