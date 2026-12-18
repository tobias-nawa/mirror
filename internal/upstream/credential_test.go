// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestCredentialRedacted(t *testing.T) {
	const secret = "s3cretToken"
	bearer, err := BearerCredential(secret)
	if err != nil {
		t.Fatal(err)
	}
	basic, err := BasicCredential("user", secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []Credential{bearer, basic} {
		tg := Target{Scheme: "https", Host: "example.com", Credential: c}
		var out []string
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			out = append(out, fmt.Sprintf(verb, c), fmt.Sprintf(verb, tg), fmt.Sprintf(verb, &tg))
		}
		out = append(out, c.String(), c.GoString(), fmt.Sprint(c), fmt.Sprintln(c))
		for _, v := range []any{c, tg, &tg, map[string]Credential{"k": c}} {
			j, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, string(j))
		}
		text, _ := c.MarshalText()
		out = append(out, string(text))
		var buf bytes.Buffer
		slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "cred", c, "target", tg)
		slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "cred", c)
		out = append(out, buf.String())
		for _, s := range out {
			if strings.Contains(s, secret) || strings.Contains(s, "czNjcmV0VG9rZW4") || strings.Contains(s, c.header) {
				t.Errorf("secret printed: %s", s)
			}
			if !strings.Contains(s, redacted) {
				t.Errorf("no redaction marker: %s", s)
			}
		}
	}
}

func TestCredentialConstructors(t *testing.T) {
	cases := []struct {
		name string
		make func() (Credential, error)
		ok   bool
	}{
		{"bearer", func() (Credential, error) { return BearerCredential("npm_abc.DEF-1~2+3/4==") }, true},
		{"bearer empty", func() (Credential, error) { return BearerCredential("") }, false},
		{"bearer only padding", func() (Credential, error) { return BearerCredential("==") }, false},
		{"bearer with space", func() (Credential, error) { return BearerCredential("a b") }, false},
		{"bearer with newline", func() (Credential, error) { return BearerCredential("a\r\nX-Evil: 1") }, false},
		{"bearer with padding inside", func() (Credential, error) { return BearerCredential("a=b") }, false},
		{"basic", func() (Credential, error) { return BasicCredential("user", "p:w d") }, true},
		{"basic empty user", func() (Credential, error) { return BasicCredential("", "pw") }, false},
		{"basic user with colon", func() (Credential, error) { return BasicCredential("a:b", "pw") }, false},
		{"basic user with control", func() (Credential, error) { return BasicCredential("a\x00", "pw") }, false},
		{"basic empty password", func() (Credential, error) { return BasicCredential("user", "") }, false},
		{"basic password with control", func() (Credential, error) { return BasicCredential("user", "p\x7f") }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := tc.make()
			if (err == nil) != tc.ok {
				t.Fatalf("got %v, want ok=%v", err, tc.ok)
			}
			if c.IsZero() == tc.ok {
				t.Fatalf("IsZero is %v", c.IsZero())
			}
			if err != nil && strings.Contains(err.Error(), "pw") {
				t.Fatalf("the error holds the secret: %v", err)
			}
		})
	}
}
