// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

func TestTokenFrom(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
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

// A Token that ends up in a log line or an error by mistake prints nothing of its value.
func TestTokenRedacted(t *testing.T) {
	const secret = "mirror_pull_1_supersecret"
	tok := newToken(secret)
	s := struct{ T Token }{tok}
	var out []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%10s"} {
		out = append(out, fmt.Sprintf(verb, tok), fmt.Sprintf(verb, s), fmt.Sprintf(verb, &s))
	}
	out = append(out, tok.String(), tok.GoString(), fmt.Sprint(tok), fmt.Sprintln(tok))
	j, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, string(j))
	txt, err := tok.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, string(txt))
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "token", tok, "s", s)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "token", tok, "s", s)
	out = append(out, buf.String())
	for _, o := range out {
		if strings.Contains(o, "supersecret") || strings.Contains(o, "73757065") {
			t.Fatalf("secret in %q", o)
		}
	}
	if !strings.Contains(string(j), redacted) || !strings.Contains(buf.String(), redacted) {
		t.Fatalf("no redacted marker: %s %s", j, buf.String())
	}
}

// fmt and slog do not call the methods of a value in an unexported field; they print its fields.
func TestTokenInUnexportedField(t *testing.T) {
	type call struct {
		mirror string
		tok    Token
	}
	type outer struct {
		c   call
		ptr *call
	}
	c := call{"main", newToken("mirror_pull_1_supersecret")}
	o := outer{c, &c}
	var out []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		out = append(out, fmt.Sprintf(verb, c), fmt.Sprintf(verb, &c), fmt.Sprintf(verb, o))
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "call", c, "outer", o, "ptr", &c)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "call", c, "outer", o, "ptr", &c)
	out = append(out, buf.String())
	for _, s := range out {
		if strings.Contains(s, "supersecret") || strings.Contains(s, "73757065") {
			t.Fatalf("secret in %q", s)
		}
	}
}

func TestTokenEmpty(t *testing.T) {
	var tok Token
	if !tok.Empty() || tok.String() != "" || fmt.Sprint(tok) != "" {
		t.Fatalf("empty token prints %q", tok.String())
	}
	if newToken("x").Empty() {
		t.Fatal("token with a value is empty")
	}
}
