// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"strings"
	"testing"
)

func TestFindBearer(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   bearerChallenge
		ok     bool
	}{
		{"docker hub", []string{`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",` +
			`scope="repository:library/alpine:pull"`}, bearerChallenge{"https://auth.docker.io/token",
			"registry.docker.io", "repository:library/alpine:pull"}, true},
		{"case and spaces", []string{`BEARER  Realm = "https://a/t" , SERVICE=reg`},
			bearerChallenge{realm: "https://a/t", service: "reg"}, true},
		{"after basic", []string{`Basic realm="x", Bearer realm="https://a/t"`}, bearerChallenge{realm: "https://a/t"},
			true},
		{"second line", []string{`Basic realm="x"`, `Bearer realm="https://a/t"`}, bearerChallenge{realm: "https://a/t"},
			true},
		{"broken line skipped", []string{`Bearer realm="https://evil/t`, `Bearer realm="https://a/t"`},
			bearerChallenge{realm: "https://a/t"}, true},
		{"escape", []string{`Bearer realm="https://a/t\"x"`}, bearerChallenge{realm: `https://a/t"x`}, true},
		{"no realm", []string{`Bearer service="reg"`}, bearerChallenge{}, false},
		{"basic only", []string{`Basic realm="x"`}, bearerChallenge{}, false},
		{"none", nil, bearerChallenge{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := findBearer(tt.values)
			if got != tt.want || ok != tt.ok {
				t.Errorf("findBearer = %+v, %v; want %+v, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestParseChallengesRefuses(t *testing.T) {
	many := strings.Repeat("Basic, ", maxChallenges+1)
	params := "Bearer "
	for i := 0; i <= maxChallengeParams; i++ {
		params += "p" + strings.Repeat("x", i) + "=v, "
	}
	for _, s := range []string{
		`realm="x"`,                      // a parameter before the scheme
		`Bearer realm="a", realm="b"`,    // a parameter twice
		`Bearer realm="a` + "\x01" + `"`, // a control byte in a quoted string
		`Bearer realm="a\` + "\x01" + `"`,
		`Bearer realm="a\`,
		`Bearer realm=`,
		`Bearer realm=,`,
		`Bearer abc==`, // token68
		"Bearer \x00",
		`Bearer realm="` + strings.Repeat("a", maxChallengeBytes) + `"`,
		many,
		params,
	} {
		if got := parseChallenges(s); got != nil {
			t.Errorf("parseChallenges(%.40q) = %+v, want nil", s, got)
		}
	}
	if got := parseChallenges(`Basic, Bearer realm=x`); len(got) != 2 || got[1].params["realm"] != "x" {
		t.Errorf("two challenges: %+v", got)
	}
}

// FuzzParseChallenges: the parser never panics, and every challenge it returns has a scheme and a parameter set
// within the limits, with names in lower case and values without a control byte.
func FuzzParseChallenges(f *testing.F) {
	for _, s := range []string{`Bearer realm="https://a/t",service="s",scope="repository:x:pull"`,
		`Basic realm="x", Bearer realm=y`, `Bearer realm="a\"b"`, `Bearer abc==`, `,,Bearer`, ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := parseChallenges(s)
		if len(got) > maxChallenges {
			t.Fatalf("%d challenges", len(got))
		}
		for _, c := range got {
			if c.scheme == "" || c.scheme != strings.ToLower(c.scheme) || len(c.params) > maxChallengeParams {
				t.Fatalf("challenge %+v", c)
			}
			for k, v := range c.params {
				if k != strings.ToLower(k) || strings.ContainsFunc(v, func(r rune) bool {
					return r < 0x20 && r != '\t' || r == 0x7f
				}) {
					t.Fatalf("parameter %q=%q", k, v)
				}
			}
		}
	})
}
