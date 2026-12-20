// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"strings"
	"testing"
)

// TestVerifyStructure changes a valid token on the wire: parts, encoding, signature, and payload.
func TestVerifyStructure(t *testing.T) {
	k := keysOnce()
	tok := signed(t, "RS256", "rsa", k.rsa, validClaims(), nil)
	parts := strings.Split(tok, ".")
	other := validClaims()
	other["sub"] = "admin"
	otherPayload := b64(mustJSON(t, other))
	flipped := []byte(parts[2])
	if flipped[10] == 'A' {
		flipped[10] = 'B'
	} else {
		flipped[10] = 'A'
	}
	cases := []struct{ name, token, want string }{
		{"valid", tok, ""},
		{"tampered payload", parts[0] + "." + otherPayload + "." + parts[2], "signature does not match"},
		{"tampered signature", parts[0] + "." + parts[1] + "." + string(flipped), "signature does not match"},
		{"signature cut short", parts[0] + "." + parts[1] + "." + parts[2][:len(parts[2])-4], "ID token"},
		{"four parts", tok + "." + parts[2], "three parts"},
		{"five parts (JWE)", tok + ".AA.AA", "three parts"},
		{"two parts", parts[0] + "." + parts[1], "three parts"},
		{"empty signature", parts[0] + "." + parts[1] + ".", "part 3"},
		{"empty payload", parts[0] + ".." + parts[2], "part 2"},
		{"padding", parts[0] + "." + parts[1] + "=." + parts[2], "part 2"},
		{"padding on the signature", tok + "==", "part 3"},
		{"standard base64 characters", parts[0] + "." + strings.ReplaceAll(parts[1], "_", "/") + "x/+." + parts[2], "part 2"},
		{"line break", parts[0] + "." + parts[1][:5] + "\n" + parts[1][5:] + "." + parts[2], "part 2"},
		{"space", " " + tok, "part 1"},
		{"too large", parts[0] + "." + strings.Repeat("A", maxTokenBytes) + "." + parts[2], "larger than"},
		{"empty", "", "three parts"},
	}
	v := testVerifier(t, testConfig())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(NewSecret(tc.token), testNonce, Secret{})
			wantErr(t, err, tc.want)
		})
	}
}

// TestDecodeB64Strict checks that one byte string has one encoding: no padding, no line breaks, no spare bits.
func TestDecodeB64Strict(t *testing.T) {
	cases := []struct {
		in string
		ok bool
	}{
		{"QQ", true},
		{"QR", false},
		{"QQ==", false},
		{"Q Q", false},
		{"Q\nQ", false},
		{"Q\rQ", false},
		{"Q+Q/", false},
		{"Q", false},
		{"", true},
	}
	for _, tc := range cases {
		_, err := decodeB64(tc.in)
		if (err == nil) != tc.ok {
			t.Errorf("decodeB64(%q): err %v, want ok %v", tc.in, err, tc.ok)
		}
	}
}

func TestVerifyHeader(t *testing.T) {
	cases := []struct {
		name  string
		extra map[string]any
		want  string
	}{
		{"typ JWT", map[string]any{"typ": "JWT"}, ""},
		{"typ jwt", map[string]any{"typ": "jwt"}, ""},
		{"typ of an access token", map[string]any{"typ": "at+jwt"}, "typ other than JWT"},
		{"typ not a string", map[string]any{"typ": 1}, "typ is not a string"},
		{"crit", map[string]any{"crit": []string{"exp"}}, "has crit"},
		{"cty nested token", map[string]any{"cty": "JWT"}, "has cty"},
		{"b64", map[string]any{"b64": false}, "has b64"},
		{"enc", map[string]any{"enc": "A256GCM"}, "has enc"},
		{"zip", map[string]any{"zip": "DEF"}, "has zip"},
		{"empty kid", map[string]any{"kid": ""}, "empty kid"},
		{"kid not a string", map[string]any{"kid": 7}, "kid is not a string"},
		{"jku is not followed", map[string]any{"jku": "https://evil.example.com/keys"}, ""},
		{"embedded jwk is not used", map[string]any{"jwk": rsaJWK("rsa", &keysOnce().rsa2.PublicKey)}, ""},
		{"alg not a string", map[string]any{"alg": []string{"RS256"}}, "alg is not a string"},
		{"alg empty", map[string]any{"alg": ""}, "alg is missing"},
	}
	k := keysOnce()
	v := testVerifier(t, testConfig())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := signed(t, "RS256", "rsa", k.rsa, validClaims(), tc.extra)
			_, err := v.Verify(NewSecret(tok), testNonce, Secret{})
			wantErr(t, err, tc.want)
		})
	}
}

func TestVerifyRawHeader(t *testing.T) {
	cases := []struct{ name, header, want string }{
		{"duplicate alg", `{"alg":"none","alg":"RS256","kid":"rsa"}`, "appears twice"},
		{"duplicate kid", `{"alg":"RS256","kid":"other","kid":"rsa"}`, "appears twice"},
		{"upper case ALG", `{"ALG":"RS256","kid":"rsa"}`, "alg is missing"},
		{"not an object", `"RS256"`, "not a JSON object"},
	}
	k := keysOnce()
	v := testVerifier(t, testConfig())
	payload := mustJSON(t, validClaims())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := signRaw(t, "RS256", k.rsa, []byte(tc.header), payload)
			_, err := v.Verify(NewSecret(tok), testNonce, Secret{})
			wantErr(t, err, tc.want)
		})
	}
}
