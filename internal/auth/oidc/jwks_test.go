// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"maps"
	"strings"
	"testing"
)

func with(m map[string]any, kv ...any) map[string]any {
	out := maps.Clone(m)
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(out, kv[i].(string))
			continue
		}
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

func TestParseKeySetRefusesSet(t *testing.T) {
	k := keysOnce()
	r := rsaJWK("rsa", &k.rsa.PublicKey)
	many := make([]map[string]any, maxKeys+1)
	for i := range many {
		many[i] = r
	}
	cases := []struct {
		name string
		doc  string
		want string
	}{
		{"duplicate kid", string(jwksDoc(t, r, rsaJWK("rsa", &k.rsa2.PublicKey))), "same kid"},
		{"duplicate kid of two kinds", string(jwksDoc(t, r, ecJWK("rsa", &k.p256.PublicKey))), "same kid"},
		{"private RSA key", string(jwksDoc(t, with(r, "d", "AQAB"))), "private or symmetric"},
		{"symmetric key", string(jwksDoc(t, map[string]any{"kty": "oct", "kid": "h", "k": "c2VjcmV0"})), "private or symmetric"},
		{"no usable key", string(jwksDoc(t, with(r, "use", "enc"))), "no key that can check"},
		{"empty list", `{"keys":[]}`, "no key that can check"},
		{"keys missing", `{}`, "keys is missing"},
		{"keys an object", `{"keys":{}}`, "keys is missing or not a list"},
		{"key not an object", `{"keys":[1]}`, "a key: not a JSON object"},
		{"empty kid", string(jwksDoc(t, with(r, "kid", ""))), "kid is empty"},
		{"kid with a control character", string(jwksDoc(t, with(r, "kid", "a\x01"))), "control character"},
		{"kid a number", string(jwksDoc(t, with(r, "kid", 1))), "kid is not a string"},
		{"duplicate member", `{"keys":[],"keys":[]}`, "appears twice"},
		{"too many keys", string(jwksDoc(t, many...)), "more than 100 keys"},
		{"too large", `{"keys":[` + strings.Repeat(" ", maxKeySetBytes) + `]}`, "larger than"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseKeySet([]byte(tc.doc))
			wantErr(t, err, tc.want)
		})
	}
}

// TestParseKeySetIgnoresKey checks the keys that RFC 7517 section 5 says to ignore. Each set also holds a usable
// key, and a token with the kid of the ignored key names the reason.
func TestParseKeySetIgnoresKey(t *testing.T) {
	k := keysOnce()
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	r := rsaJWK("x", &k.rsa.PublicKey)
	ec := ecJWK("x", &k.p256.PublicKey)
	ed := edJWK("x", k.ed.Public().(ed25519.PublicKey))
	n := r["n"].(string)
	cases := []struct {
		name string
		key  map[string]any
		want string
	}{
		{"use enc", with(r, "use", "enc"), "use is not sig"},
		{"key_ops without verify", with(r, "key_ops", []string{"encrypt"}), "key_ops do not contain verify"},
		{"key_ops not a list", with(r, "key_ops", "verify"), "key_ops is not a list"},
		{"unknown kty", with(r, "kty", "XYZ"), "not RSA, EC, or OKP"},
		{"kty missing", with(r, "kty", nil), "not RSA, EC, or OKP"},
		{"RSA of 1024 bits", rsaJWK("x", &small.PublicKey), "1024 bits"},
		{"RSA n missing", with(r, "n", nil), "n is missing"},
		{"RSA e missing", with(r, "e", nil), "e is missing"},
		{"RSA n with a leading zero", with(r, "n", b64(append([]byte{0}, k.rsa.N.Bytes()...))), "shortest form"},
		{"RSA n padded", with(r, "n", n+"="), "n is not base64url"},
		{"RSA e even", with(r, "e", b64([]byte{1, 0, 0})), "exponent"},
		{"RSA e one", with(r, "e", b64([]byte{1})), "exponent"},
		{"RSA e too long", with(r, "e", b64([]byte{1, 0, 0, 0, 1})), "shortest form"},
		{"RSA e too large", with(r, "e", b64([]byte{0xff, 0xff, 0xff, 0xff})), "exponent"},
		{"RSA n even", with(r, "n", b64(append(k.rsa.N.Bytes()[:255:255], 2))), "even"},
		{"RSA with alg ES256", with(r, "alg", "ES256"), "alg does not match"},
		{"RSA with alg RS512", with(r, "alg", "RS512"), "alg does not match"},
		{"RSA with alg HS256", with(r, "alg", "HS256"), "alg does not match"},
		{"EC curve P-521", with(ec, "crv", "P-521"), "not P-256 or P-384"},
		{"EC x short", with(ec, "x", b64(make([]byte, 31))), "length of the curve"},
		{"EC y missing", with(ec, "y", nil), "y is missing"},
		{"EC point not on the curve", with(ec, "y", b64(make([]byte, 32))), "not on the curve"},
		{"EC P-256 with alg ES384", with(ec, "alg", "ES384"), "alg does not match"},
		{"OKP Ed448", with(ed, "crv", "Ed448"), "not Ed25519"},
		{"OKP X25519", with(ed, "crv", "X25519"), "not Ed25519"},
		{"OKP x short", with(ed, "x", b64(make([]byte, 31))), "length of an Ed25519"},
		{"OKP with alg ES256", with(ed, "alg", "ES256"), "alg does not match"},
		{"OKP crv not a string", with(ed, "crv", 1), "crv is not a string"},
		{"OKP x missing", with(ed, "x", nil), "x is missing"},
		{"EC crv not a string", with(ec, "crv", 1), "crv is not a string"},
		{"use not a string", with(r, "use", 1), "use is not a string"},
		{"alg not a string", with(r, "alg", 1), "alg is not a string"},
		{"kty not a string", with(r, "kty", 1), "kty is not a string"},
	}
	usable := rsaJWK("good", &k.rsa2.PublicKey)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			set, err := ParseKeySet(jwksDoc(t, tc.key, usable))
			if err != nil {
				t.Fatal(err)
			}
			_, err = set.lookup("x", true, "RS256")
			wantErr(t, err, tc.want)
		})
	}
}

func TestParseKeySetAcceptsKey(t *testing.T) {
	k := keysOnce()
	cases := []struct {
		name string
		key  map[string]any
		alg  string
	}{
		{"RSA without use and alg", with(rsaJWK("x", &k.rsa.PublicKey), "use", nil, "alg", nil), "RS256"},
		{"RSA with key_ops verify", with(rsaJWK("x", &k.rsa.PublicKey), "key_ops", []string{"verify"}), "RS256"},
		{"EC P-256 with alg", with(ecJWK("x", &k.p256.PublicKey), "alg", "ES256"), "ES256"},
		{"EC P-384", ecJWK("x", &k.p384.PublicKey), "ES384"},
		{"Ed25519 with alg EdDSA", with(edJWK("x", k.ed.Public().(ed25519.PublicKey)), "alg", "EdDSA"), "Ed25519"},
		{"Ed25519 with alg Ed25519", with(edJWK("x", k.ed.Public().(ed25519.PublicKey)), "alg", "Ed25519"), "EdDSA"},
		{"with a certificate chain", with(rsaJWK("x", &k.rsa.PublicKey), "x5c", []string{"AAAA"}), "RS256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			set, err := ParseKeySet(jwksDoc(t, tc.key))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := set.lookup("x", true, tc.alg); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestParseKeySetEncryptionKeyMayShareKid(t *testing.T) {
	k := keysOnce()
	set, err := ParseKeySet(jwksDoc(t, with(rsaJWK("a", &k.rsa2.PublicKey), "use", "enc"), rsaJWK("a", &k.rsa.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := set.lookup("a", true, "RS256"); err != nil {
		t.Fatal(err)
	}
}
