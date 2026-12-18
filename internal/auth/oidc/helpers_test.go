// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testIssuer   = "https://login.example.com/"
	testClientID = "mirror"
)

// testNow is the clock of every test.
var testNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func fixedClock() time.Time { return testNow }

// testKeys are generated once per test binary: an RSA key takes a noticeable time.
type testKeys struct {
	rsa  *rsa.PrivateKey
	rsa2 *rsa.PrivateKey
	p256 *ecdsa.PrivateKey
	p384 *ecdsa.PrivateKey
	ed   ed25519.PrivateKey
}

var keysOnce = sync.OnceValue(func() *testKeys {
	k := &testKeys{}
	var err error
	if k.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		panic(err)
	}
	if k.rsa2, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		panic(err)
	}
	if k.p256, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		panic(err)
	}
	if k.p384, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
		panic(err)
	}
	if _, k.ed, err = ed25519.GenerateKey(rand.Reader); err != nil {
		panic(err)
	}
	return k
})

func b64(b []byte) string { return b64URL.EncodeToString(b) }

func testConfig() Config {
	return Config{
		Issuer:      testIssuer,
		ClientID:    testClientID,
		Scopes:      []string{"openid", "profile", "email"},
		GroupsClaim: "groups",
	}
}

// allAlgorithms is a config that allows every supported algorithm.
func allAlgorithms() Config {
	c := testConfig()
	c.Algorithms = []string{"RS256", "ES256", "ES384", "EdDSA", "Ed25519"}
	return c
}

func discoveryMap() map[string]any {
	return map[string]any{
		"issuer":                                         testIssuer,
		"authorization_endpoint":                         "https://login.example.com/authorize",
		"token_endpoint":                                 "https://login.example.com/token",
		"jwks_uri":                                       "https://login.example.com/keys",
		"userinfo_endpoint":                              "https://login.example.com/userinfo",
		"response_types_supported":                       []string{"code", "id_token"},
		"code_challenge_methods_supported":               []string{"plain", "S256"},
		"id_token_signing_alg_values_supported":          []string{"RS256", "ES256", "ES384", "EdDSA", "Ed25519"},
		"authorization_response_iss_parameter_supported": true,
		"subject_types_supported":                        []string{"public"},
	}
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testProviderFor(t testing.TB, cfg Config, mod func(map[string]any)) *Provider {
	t.Helper()
	doc := discoveryMap()
	if mod != nil {
		mod(doc)
	}
	p, err := ParseDiscovery(mustJSON(t, doc), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testProvider(t testing.TB) *Provider { return testProviderFor(t, testConfig(), nil) }

func rsaJWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
		"n": b64(pub.N.Bytes()), "e": b64(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func ecJWK(kid string, pub *ecdsa.PublicKey) map[string]any {
	size := pub.Params().BitSize / 8
	crv := "P-256"
	if size == 48 {
		crv = "P-384"
	}
	x, y := make([]byte, size), make([]byte, size)
	raw, err := pub.Bytes()
	if err != nil {
		panic(err)
	}
	copy(x, raw[1:1+size])
	copy(y, raw[1+size:])
	return map[string]any{"kty": "EC", "kid": kid, "crv": crv, "x": b64(x), "y": b64(y)}
}

func edJWK(kid string, pub ed25519.PublicKey) map[string]any {
	return map[string]any{"kty": "OKP", "kid": kid, "crv": "Ed25519", "x": b64(pub)}
}

// standardJWKS holds one key of every supported kind.
func standardJWKS() []map[string]any {
	k := keysOnce()
	return []map[string]any{
		rsaJWK("rsa", &k.rsa.PublicKey),
		ecJWK("p256", &k.p256.PublicKey),
		ecJWK("p384", &k.p384.PublicKey),
		edJWK("ed", k.ed.Public().(ed25519.PublicKey)),
	}
}

func jwksDoc(t testing.TB, keys ...map[string]any) []byte {
	t.Helper()
	return mustJSON(t, map[string]any{"keys": keys})
}

func testKeySet(t testing.TB) *KeySet {
	t.Helper()
	set, err := ParseKeySet(jwksDoc(t, standardJWKS()...))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// signRaw signs header and payload as given, so a test can send JSON that encoding/json would never write.
func signRaw(t testing.TB, alg string, priv crypto.Signer, header, payload []byte) string {
	t.Helper()
	input := b64(header) + "." + b64(payload)
	return input + "." + b64(signBytes(t, alg, priv, []byte(input)))
}

func signBytes(t testing.TB, alg string, priv crypto.Signer, input []byte) []byte {
	t.Helper()
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		sum := sha256.Sum256(input)
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	case *ecdsa.PrivateKey:
		var digest []byte
		if alg == "ES384" {
			s := sha512.Sum384(input)
			digest = s[:]
		} else {
			s := sha256.Sum256(input)
			digest = s[:]
		}
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			t.Fatal(err)
		}
		size := k.Params().BitSize / 8
		sig := make([]byte, 2*size)
		r.FillBytes(sig[:size])
		s.FillBytes(sig[size:])
		return sig
	case ed25519.PrivateKey:
		return ed25519.Sign(k, input)
	}
	t.Fatalf("no signer for %T", priv)
	return nil
}

func validClaims() map[string]any {
	return map[string]any{
		"iss":   testIssuer,
		"sub":   "user-1",
		"aud":   testClientID,
		"exp":   testNow.Add(5 * time.Minute).Unix(),
		"iat":   testNow.Unix(),
		"nonce": "nonce-1",
		"email": "user@example.com",
		"name":  "Some User",
		"groups": []string{
			"engineering", "mirror-admins",
		},
	}
}

// signed returns a token for claims, with header values added to alg and kid.
func signed(t testing.TB, alg, kid string, priv crypto.Signer, claims map[string]any, extra map[string]any) string {
	t.Helper()
	h := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		h["kid"] = kid
	}
	maps.Copy(h, extra)
	return signRaw(t, alg, priv, mustJSON(t, h), mustJSON(t, claims))
}

func testVerifier(t testing.TB, cfg Config) *Verifier {
	t.Helper()
	v, err := NewVerifier(cfg, testProviderFor(t, cfg, nil), testKeySet(t), fixedClock)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("no error, want one containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err, want)
	}
}

// fakeGetter answers every Get with one response and records the address.
type fakeGetter struct {
	status int
	ctype  string
	body   []byte
	err    error
	nilRes bool
	got    string
}

func (g *fakeGetter) Get(_ context.Context, rawURL string) (*http.Response, error) {
	g.got = rawURL
	if g.err != nil {
		return nil, g.err
	}
	if g.nilRes {
		return nil, nil
	}
	return response(g.status, g.ctype, g.body), nil
}

func response(status int, ctype string, body []byte) *http.Response {
	h := http.Header{}
	if ctype != "" {
		h.Set("Content-Type", ctype)
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(body))}
}

var errNetwork = errors.New("connection refused")
