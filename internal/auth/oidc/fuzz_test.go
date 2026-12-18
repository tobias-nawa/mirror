// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"net/url"
	"strings"
	"testing"
)

// FuzzParseJWS feeds damaged tokens to the JWS parser. It must never panic, and whatever it accepts has three
// base64url parts that encode exactly what it returns.
func FuzzParseJWS(f *testing.F) {
	k := keysOnce()
	f.Add(signed(f, "RS256", "rsa", k.rsa, validClaims(), nil))
	f.Add(signed(f, "ES256", "p256", k.p256, validClaims(), map[string]any{"crit": []string{"x"}}))
	f.Add(signed(f, "EdDSA", "", k.ed, validClaims(), nil))
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	f.Add("a.b.c.d.e")
	f.Add("..")
	f.Fuzz(func(t *testing.T, raw string) {
		tok, err := parseJWS(raw)
		if err != nil {
			return
		}
		parts := strings.Split(raw, ".")
		if len(parts) != 3 || string(tok.input) != parts[0]+"."+parts[1] {
			t.Fatalf("accepted %q with input %q", raw, tok.input)
		}
		if b64(tok.payload) != parts[1] || b64(tok.signature) != parts[2] {
			t.Fatalf("accepted %q with a second encoding of a part", raw)
		}
		if tok.alg == "" || strings.EqualFold(tok.alg, "none") || (tok.hasKID && tok.kid == "") {
			t.Fatalf("accepted header alg %q kid %q", tok.alg, tok.kid)
		}
	})
}

// FuzzVerify runs the whole check on damaged tokens against real keys. Nothing but the seed tokens may pass.
func FuzzVerify(f *testing.F) {
	k := keysOnce()
	valid := signed(f, "RS256", "rsa", k.rsa, validClaims(), nil)
	f.Add(valid)
	f.Add(signed(f, "ES256", "p256", k.p256, validClaims(), nil))
	f.Add(strings.Replace(valid, ".", "..", 1))
	v := testVerifier(f, testConfig())
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := v.Verify(NewSecret(raw), testNonce, Secret{})
		if err == nil && u.Subject != "user-1" {
			t.Fatalf("accepted a token for %q", u.Subject)
		}
	})
}

// FuzzParseKeySet feeds damaged key sets to the parser. It must never panic, and every key it keeps is bound to a
// kind that has an algorithm.
func FuzzParseKeySet(f *testing.F) {
	f.Add(jwksDoc(f, standardJWKS()...))
	f.Add([]byte(`{"keys":[{"kty":"oct","k":"AA"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","kid":"a"},{"kid":"a"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		set, err := ParseKeySet(data)
		if err != nil {
			return
		}
		if len(set.byKID)+len(set.noKID) == 0 {
			t.Fatal("accepted a set without a usable key")
		}
		for kid, key := range set.byKID {
			if key.kind == 0 || key.pub == nil || key.kid != kid {
				t.Fatalf("key %q is not bound to an algorithm", kid)
			}
		}
	})
}

// FuzzParseDiscovery feeds damaged discovery documents to the parser. Whatever it accepts names the configured
// issuer and https endpoints.
func FuzzParseDiscovery(f *testing.F) {
	f.Add(mustJSON(f, discoveryMap()))
	f.Add([]byte(`{"issuer":"https://login.example.com/","issuer":"https://evil.example.com/"}`))
	f.Add([]byte(`{"issuer":"https://login.example.com/","jwks_uri":"http://x"}`))
	cfg := testConfig()
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParseDiscovery(data, cfg)
		if err != nil {
			return
		}
		if p.issuer != cfg.Issuer || len(p.algorithms) == 0 {
			t.Fatalf("accepted issuer %q algorithms %v", p.issuer, p.algorithms)
		}
		for _, e := range []string{p.authEndpoint, p.tokenEndpoint, p.jwksURI} {
			if !strings.HasPrefix(e, "https://") {
				t.Fatalf("accepted endpoint %q", e)
			}
		}
	})
}

// FuzzCheckCallback feeds damaged callback queries to the check. Only the right state may pass.
func FuzzCheckCallback(f *testing.F) {
	l := Login{State: NewSecret("state-1"), Nonce: NewSecret("n"), Verifier: NewSecret("v")}
	f.Add("code=abc&state=state-1&iss=https%3A%2F%2Flogin.example.com%2F")
	f.Add("error=x&state=state-1")
	f.Add("code=%zz")
	p := testProvider(f)
	f.Fuzz(func(t *testing.T, q string) {
		code, err := CheckCallback(p, q, l)
		if err != nil {
			return
		}
		parsed, perr := url.ParseQuery(q)
		if perr != nil || parsed.Get("state") != "state-1" || code.IsZero() {
			t.Fatalf("accepted %q", q)
		}
	})
}
