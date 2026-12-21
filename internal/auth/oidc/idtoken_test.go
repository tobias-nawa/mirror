// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var testNonce = NewSecret("nonce-1")

func TestVerifyAlgorithms(t *testing.T) {
	k := keysOnce()
	cases := []struct {
		name, alg, kid string
		priv           crypto.Signer
		cfg            Config
		want           string
	}{
		{"RS256", "RS256", "rsa", k.rsa, testConfig(), ""},
		{"ES256", "ES256", "p256", k.p256, testConfig(), ""},
		{"ES384 (decision 0023)", "ES384", "p384", k.p384, testConfig(), "not one of"},
		{"EdDSA (decision 0023)", "EdDSA", "ed", k.ed, testConfig(), "not one of"},
		{"Ed25519 (decision 0023)", "Ed25519", "ed", k.ed, testConfig(), "not one of"},
		{"RS512 unknown", "RS512", "rsa", k.rsa, testConfig(), "not one of"},
		{"PS256 unknown", "PS256", "rsa", k.rsa, testConfig(), "not one of"},
		{"ES256 header with the RSA key", "ES256", "rsa", k.p256, testConfig(), "not a key for ES256"},
		{"RS256 header with the EC key", "RS256", "p256", k.rsa, testConfig(), "not a key for RS256"},
		{"signed by another RSA key", "RS256", "rsa", k.rsa2, testConfig(), "signature does not match"},
		{"unknown kid", "RS256", "other", k.rsa, testConfig(), "no key with the kid"},
		{"no kid with several keys", "RS256", "", k.rsa, testConfig(), "names no kid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := testVerifier(t, tc.cfg)
			tok := signed(t, tc.alg, tc.kid, tc.priv, validClaims(), nil)
			u, err := v.Verify(NewSecret(tok), testNonce, Secret{})
			wantErr(t, err, tc.want)
			if err == nil && u.Subject != "user-1" {
				t.Fatalf("subject %q", u.Subject)
			}
		})
	}
}

func TestVerifyUnknownKidIsErrUnknownKey(t *testing.T) {
	v := testVerifier(t, testConfig())
	tok := signed(t, "RS256", "rotated", keysOnce().rsa, validClaims(), nil)
	if _, err := v.Verify(NewSecret(tok), testNonce, Secret{}); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("got %v, want ErrUnknownKey", err)
	}
}

func TestVerifySingleKeyWithoutKid(t *testing.T) {
	k := keysOnce()
	jwk := rsaJWK("", &k.rsa.PublicKey)
	delete(jwk, "kid")
	set, err := ParseKeySet(jwksDoc(t, jwk))
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	v, err := NewVerifier(cfg, testProvider(t), set, fixedClock)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(NewSecret(signed(t, "RS256", "", k.rsa, validClaims(), nil)), testNonce, Secret{})
	wantErr(t, err, "")
	_, err = v.Verify(NewSecret(signed(t, "RS256", "x", k.rsa, validClaims(), nil)), testNonce, Secret{})
	if !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("got %v, want ErrUnknownKey", err)
	}
	// Core 10.1 asks for a kid only when the set holds more than one key.
	set, err = ParseKeySet(jwksDoc(t, rsaJWK("only", &k.rsa.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	if v, err = NewVerifier(cfg, testProvider(t), set, fixedClock); err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(NewSecret(signed(t, "RS256", "", k.rsa, validClaims(), nil)), testNonce, Secret{})
	wantErr(t, err, "")
}

// TestVerifyNarrowConfig checks that a config with only RS256 refuses an ES256 token.
func TestVerifyNarrowConfig(t *testing.T) {
	cfg := testConfig()
	cfg.Algorithms = []string{"RS256"}
	v := testVerifier(t, cfg)
	_, err := v.Verify(NewSecret(signed(t, "ES256", "p256", keysOnce().p256, validClaims(), nil)), testNonce, Secret{})
	wantErr(t, err, "not one of [RS256]")
	_, err = v.Verify(NewSecret(signed(t, "RS256", "rsa", keysOnce().rsa, validClaims(), nil)), testNonce, Secret{})
	wantErr(t, err, "")
}

func TestVerifyAlgorithmNotOfferedByProvider(t *testing.T) {
	cfg := testConfig()
	p := testProviderFor(t, cfg, func(d map[string]any) {
		d["id_token_signing_alg_values_supported"] = []string{"RS256"}
	})
	v, err := NewVerifier(cfg, p, testKeySet(t), fixedClock)
	if err != nil {
		t.Fatal(err)
	}
	tok := signed(t, "ES256", "p256", keysOnce().p256, validClaims(), nil)
	_, err = v.Verify(NewSecret(tok), testNonce, Secret{})
	wantErr(t, err, "not one of [RS256]")
}

// TestVerifyNone covers the unsigned token of RFC 8725 section 2.1, with and without a signature part.
func TestVerifyNone(t *testing.T) {
	v := testVerifier(t, testConfig())
	payload := b64(mustJSON(t, validClaims()))
	for _, alg := range []string{"none", "None", "NONE"} {
		header := b64(mustJSON(t, map[string]any{"alg": alg}))
		for _, tok := range []string{header + "." + payload + ".", header + "." + payload + "." + b64([]byte("x"))} {
			_, err := v.Verify(NewSecret(tok), testNonce, Secret{})
			if err == nil {
				t.Fatalf("alg %s accepted: %s", alg, tok)
			}
		}
	}
	header := b64(mustJSON(t, map[string]any{"alg": "none"}))
	_, err := v.Verify(NewSecret(header+"."+payload+"."+b64([]byte("x"))), testNonce, Secret{})
	wantErr(t, err, "not signed")
}

// TestVerifyHS256WithPublicKey is the substitution of RFC 8725 section 2.1: an HMAC over the token with the RSA
// public key as the secret.
func TestVerifyHS256WithPublicKey(t *testing.T) {
	k := keysOnce()
	der, err := x509.MarshalPKIXPublicKey(&k.rsa.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	secrets := [][]byte{der, k.rsa.N.Bytes(), mustJSON(t, rsaJWK("rsa", &k.rsa.PublicKey))}
	for _, alg := range []string{"HS256", "HS512"} {
		for _, secret := range secrets {
			header := b64(mustJSON(t, map[string]any{"alg": alg, "kid": "rsa"}))
			input := header + "." + b64(mustJSON(t, validClaims()))
			hf := sha256.New
			if alg == "HS512" {
				hf = sha512.New
			}
			mac := hmac.New(hf, secret)
			mac.Write([]byte(input))
			tok := input + "." + b64(mac.Sum(nil))
			_, err := testVerifier(t, testConfig()).Verify(NewSecret(tok), testNonce, Secret{})
			wantErr(t, err, "not one of")
		}
	}
}

func TestVerifyClaims(t *testing.T) {
	cases := []struct {
		name string
		mod  func(c map[string]any)
		want string
	}{
		{"valid", func(map[string]any) {}, ""},
		{"wrong issuer", func(c map[string]any) { c["iss"] = "https://evil.example.com/" }, "iss is not the configured"},
		{"issuer without the trailing slash", func(c map[string]any) { c["iss"] = "https://login.example.com" }, "iss is not"},
		{"issuer missing", func(c map[string]any) { delete(c, "iss") }, "iss is missing"},
		{"issuer not a string", func(c map[string]any) { c["iss"] = 1 }, "iss is not a string"},
		{"issuer null", func(c map[string]any) { c["iss"] = nil }, "iss is not a string"},
		{"wrong aud", func(c map[string]any) { c["aud"] = "other" }, "aud names an audience other"},
		{"aud list with the client", func(c map[string]any) { c["aud"] = []string{testClientID} }, ""},
		{"aud list with another audience", func(c map[string]any) { c["aud"] = []string{testClientID, "api"} }, "other than the client"},
		{"aud empty list", func(c map[string]any) { c["aud"] = []string{} }, "aud is empty"},
		{"aud missing", func(c map[string]any) { delete(c, "aud") }, "aud is missing"},
		{"aud a number", func(c map[string]any) { c["aud"] = 5 }, "aud is not a list"},
		{"azp is the client", func(c map[string]any) { c["azp"] = testClientID }, ""},
		{"azp is another client", func(c map[string]any) { c["azp"] = "other" }, "azp is not the client"},
		{"azp not a string", func(c map[string]any) { c["azp"] = true }, "azp is not a string"},
		{"expired", func(c map[string]any) { c["exp"] = testNow.Add(-time.Second).Unix() }, "expired"},
		{"expires now", func(c map[string]any) { c["exp"] = testNow.Unix() }, "expired"},
		{"exp missing", func(c map[string]any) { delete(c, "exp") }, "exp is missing"},
		{"exp a string", func(c map[string]any) { c["exp"] = "2030-01-01" }, "exp is not a number"},
		{"exp negative", func(c map[string]any) { c["exp"] = -1 }, "exp is out of range"},
		{"exp too far", func(c map[string]any) { c["exp"] = 1e12 }, "exp is out of range"},
		{"exp with a fraction", func(c map[string]any) { c["exp"] = float64(testNow.Unix()) + 0.5 }, ""},
		{"iat in the future", func(c map[string]any) { c["iat"] = testNow.Add(2 * time.Minute).Unix() }, "iat is in the future"},
		{"iat within the skew", func(c map[string]any) { c["iat"] = testNow.Add(30 * time.Second).Unix() }, ""},
		{"iat too old", func(c map[string]any) { c["iat"] = testNow.Add(-12 * time.Minute).Unix() }, "iat is more than"},
		{"iat missing", func(c map[string]any) { delete(c, "iat") }, "iat is missing"},
		{"nbf in the future", func(c map[string]any) { c["nbf"] = testNow.Add(2 * time.Minute).Unix() }, "not valid yet"},
		{"nbf within the skew", func(c map[string]any) { c["nbf"] = testNow.Add(30 * time.Second).Unix() }, ""},
		{"nbf a string", func(c map[string]any) { c["nbf"] = "soon" }, "nbf is not a number"},
		{"nonce missing", func(c map[string]any) { delete(c, "nonce") }, "nonce is missing"},
		{"nonce wrong", func(c map[string]any) { c["nonce"] = "nonce-2" }, "nonce does not match"},
		{"nonce empty", func(c map[string]any) { c["nonce"] = "" }, "nonce is missing"},
		{"sub missing", func(c map[string]any) { delete(c, "sub") }, "sub is missing"},
		{"sub too long", func(c map[string]any) { c["sub"] = strings.Repeat("a", 256) }, "sub is longer"},
		{"sub of 255 characters", func(c map[string]any) { c["sub"] = strings.Repeat("a", 255) }, ""},
		{"sub not ASCII", func(c map[string]any) { c["sub"] = "user-\u00e9" }, "not printable ASCII"},
		{"email not a string", func(c map[string]any) { c["email"] = []string{"a"} }, "email is not a string"},
		{"name with a control character", func(c map[string]any) { c["name"] = "a\nb" }, "name holds a control"},
		{"groups a number", func(c map[string]any) { c["groups"] = 5 }, "groups is not a list"},
		{"groups an empty string", func(c map[string]any) { c["groups"] = "" }, "is empty or holds"},
		{"groups with a number", func(c map[string]any) { c["groups"] = []any{"a", 1} }, "an entry of groups"},
		{"groups with an empty entry", func(c map[string]any) { c["groups"] = []string{""} }, "is empty or holds"},
	}
	k := keysOnce()
	v := testVerifier(t, testConfig())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validClaims()
			tc.mod(c)
			_, err := v.Verify(NewSecret(signed(t, "RS256", "rsa", k.rsa, c, nil)), testNonce, Secret{})
			wantErr(t, err, tc.want)
		})
	}
}

func TestVerifyUser(t *testing.T) {
	v := testVerifier(t, testConfig())
	c := validClaims()
	u, err := v.Verify(NewSecret(signed(t, "RS256", "rsa", keysOnce().rsa, c, nil)), testNonce, Secret{})
	if err != nil {
		t.Fatal(err)
	}
	if u.Issuer != testIssuer || u.Subject != "user-1" || u.Email != "user@example.com" || u.Name != "Some User" {
		t.Fatalf("user %+v", u)
	}
	if !u.HasGroups || !slices.Equal(u.Groups, []string{"engineering", "mirror-admins"}) {
		t.Fatalf("groups %v %v", u.HasGroups, u.Groups)
	}
	delete(c, "groups")
	u, err = v.Verify(NewSecret(signed(t, "RS256", "rsa", keysOnce().rsa, c, nil)), testNonce, Secret{})
	if err != nil || u.HasGroups || u.Groups != nil {
		t.Fatalf("without groups: %+v %v", u, err)
	}
	cfg := testConfig()
	cfg.GroupsClaim = "roles"
	c["roles"] = []string{"r1"}
	c["groups"] = "ignored"
	u, err = testVerifier(t, cfg).Verify(NewSecret(signed(t, "RS256", "rsa", keysOnce().rsa, c, nil)), testNonce, Secret{})
	if err != nil || !slices.Equal(u.Groups, []string{"r1"}) {
		t.Fatalf("claim roles: %+v %v", u, err)
	}
}

// TestVerifyGroupsOneString checks that a groups claim of one string is one group.
func TestVerifyGroupsOneString(t *testing.T) {
	c := validClaims()
	c["groups"] = "engineering"
	u, err := testVerifier(t, testConfig()).Verify(NewSecret(signed(t, "RS256", "rsa", keysOnce().rsa, c, nil)),
		testNonce, Secret{})
	if err != nil || !u.HasGroups || !slices.Equal(u.Groups, []string{"engineering"}) {
		t.Fatalf("groups as one string: %+v %v", u, err)
	}
}

func TestVerifyNoNonceInLogin(t *testing.T) {
	v := testVerifier(t, testConfig())
	_, err := v.Verify(NewSecret(signed(t, "RS256", "rsa", keysOnce().rsa, validClaims(), nil)), Secret{}, Secret{})
	wantErr(t, err, "login has no nonce")
}

func atHash(h crypto.Hash, token string) string {
	d := h.New()
	d.Write([]byte(token))
	sum := d.Sum(nil)
	return b64(sum[:len(sum)/2])
}

func TestVerifyAtHash(t *testing.T) {
	k := keysOnce()
	access := NewSecret("access-token-1")
	cases := []struct {
		name, alg, kid string
		priv           crypto.Signer
		hash           string
		access         Secret
		want           string
	}{
		{"RS256 match", "RS256", "rsa", k.rsa, atHash(crypto.SHA256, "access-token-1"), access, ""},
		{"ES256 match", "ES256", "p256", k.p256, atHash(crypto.SHA256, "access-token-1"), access, ""},
		{"ES256 with a SHA-384 hash", "ES256", "p256", k.p256, atHash(crypto.SHA384, "access-token-1"), access, "does not match"},
		{"other token", "RS256", "rsa", k.rsa, atHash(crypto.SHA256, "access-token-2"), access, "does not match"},
		{"no access token", "RS256", "rsa", k.rsa, atHash(crypto.SHA256, "access-token-1"), Secret{}, "no access token"},
	}
	v := testVerifier(t, testConfig())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validClaims()
			c["at_hash"] = tc.hash
			_, err := v.Verify(NewSecret(signed(t, tc.alg, tc.kid, tc.priv, c, nil)), testNonce, tc.access)
			wantErr(t, err, tc.want)
		})
	}
}

// TestVerifyRawPayload sends claims that encoding/json would not write: duplicate names, other case, bad escapes.
func TestVerifyRawPayload(t *testing.T) {
	exp := testNow.Add(time.Minute).Unix()
	iat := testNow.Unix()
	base := `"iss":"` + testIssuer + `","aud":"mirror","exp":` + itoa(exp) + `,"iat":` + itoa(iat) + `,"nonce":"nonce-1"`
	cases := []struct{ name, payload, want string }{
		{"valid", `{` + base + `,"sub":"u"}`, ""},
		{"duplicate sub", `{` + base + `,"sub":"u","sub":"admin"}`, "appears twice"},
		{"duplicate iss", `{"iss":"https://evil.example.com/",` + base + `,"sub":"u"}`, "appears twice"},
		{"upper case name", `{` + base + `,"SUB":"u"}`, "sub is missing"},
		{"lone surrogate", `{` + base + `,"sub":"\ud800"}`, "invalid character"},
		{"invalid UTF-8", `{` + base + `,"sub":"` + string([]byte{0xff}) + `"}`, "UTF-8"},
		{"trailing data", `{` + base + `,"sub":"u"} {}`, "data after"},
		{"an array", `[1]`, "not a JSON object"},
		{"cut off", `{` + base, "not valid JSON"},
	}
	k := keysOnce()
	v := testVerifier(t, testConfig())
	header := mustJSON(t, map[string]any{"alg": "RS256", "kid": "rsa"})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(NewSecret(signRaw(t, "RS256", k.rsa, header, []byte(tc.payload))), testNonce, Secret{})
			wantErr(t, err, tc.want)
		})
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestNewVerifier(t *testing.T) {
	cfg := testConfig()
	p := testProvider(t)
	set := testKeySet(t)
	if _, err := NewVerifier(cfg, nil, set, fixedClock); err == nil {
		t.Fatal("no provider accepted")
	}
	if _, err := NewVerifier(cfg, p, nil, fixedClock); err == nil {
		t.Fatal("no key set accepted")
	}
	if _, err := NewVerifier(cfg, p, set, nil); err == nil {
		t.Fatal("no clock accepted")
	}
	bad := cfg
	bad.ClientID = ""
	if _, err := NewVerifier(bad, p, set, fixedClock); err == nil {
		t.Fatal("bad config accepted")
	}
	narrow := cfg
	narrow.Algorithms = []string{"RS256"}
	if _, err := NewVerifier(narrow, p, set, fixedClock); err == nil {
		t.Fatal("provider parsed with a wider algorithm list accepted")
	}
	other := cfg
	other.Issuer = "https://other.example.com/"
	if _, err := NewVerifier(other, p, set, fixedClock); err == nil {
		t.Fatal("provider of another issuer accepted")
	}
}
