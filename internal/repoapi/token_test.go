// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

func TestTokenFrom(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	// The parts of a token are built here, so the test holds no value that a secret scanner flags.
	id, secret := strings.Repeat("0a", 8), strings.Repeat("1b", 32)
	bare := func(kind, id, secret string) string { return "mirror_" + kind + "_" + id + "_" + secret }
	cases := []struct {
		name   string
		values []string
		token  string
		ok     bool
	}{
		{"no header", nil, "", true},
		{"bearer", []string{"Bearer mirror_pull_1_abc"}, "mirror_pull_1_abc", true},
		{"bearer lower case", []string{"bearer tok"}, "tok", true},
		{"bearer extra spaces", []string{"Bearer   tok  "}, "tok", true},
		{"bearer padding", []string{"Bearer abc+/=="}, "abc+/==", true},
		{"bearer empty", []string{"Bearer "}, "", false},
		{"bearer only padding", []string{"Bearer =="}, "", false},
		{"bearer with space inside", []string{"Bearer a b"}, "", false},
		{"bearer with comma", []string{"Bearer a,b"}, "", false},
		{"bearer padding inside", []string{"Bearer a=b"}, "", false},
		{"bearer no space", []string{"Bearertok"}, "", false},
		{"basic", []string{"Basic " + b64("token:secret")}, "secret", true},
		{"basic upper case", []string{"BASIC " + b64("x:secret")}, "secret", true},
		{"basic empty user", []string{"Basic " + b64(":secret")}, "secret", true},
		{"basic colon in password", []string{"Basic " + b64("u:a:b")}, "a:b", true},
		{"basic empty password", []string{"Basic " + b64("token:")}, "", false},
		{"basic no colon", []string{"Basic " + b64("secret")}, "", false},
		{"basic bad base64", []string{"Basic !!!"}, "", false},
		{"basic control character", []string{"Basic " + b64("u:a\x00b")}, "", false},
		{"basic delete character", []string{"Basic " + b64("u\x7f:ab")}, "", false},
		{"basic empty", []string{"Basic "}, "", false},
		{"bare pull token", []string{bare("pull", id, secret)}, bare("pull", id, secret), true},
		{"bare api token", []string{bare("api", id, secret)}, bare("api", id, secret), true},
		{"bare token with spaces around", []string{" " + bare("pull", id, secret) + " "}, "", false},
		{"bare other kind", []string{bare("push", id, secret)}, "", false},
		{"bare upper-case hex", []string{bare("pull", strings.ToUpper(id), secret)}, "", false},
		{"bare short id", []string{bare("pull", id[1:], secret)}, "", false},
		{"bare long secret", []string{bare("pull", id, secret+"0")}, "", false},
		{"bare no secret", []string{"mirror_pull_" + id}, "", false},
		{"bare other value", []string{"tok"}, "", false},
		{"unknown scheme", []string{"Digest abc"}, "", false},
		{"scheme only", []string{"Bearer"}, "", false},
		{"empty value", []string{""}, "", false},
		{"two values", []string{"Bearer a", "Bearer a"}, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.values {
				h.Add("Authorization", v)
			}
			tok, ok := tokenFrom(h)
			if ok != tc.ok || tok.Reveal() != tc.token {
				t.Fatalf("got %v, ok %v; want %q, ok %v", tok.Reveal(), ok, tc.token, tc.ok)
			}
		})
	}
}
