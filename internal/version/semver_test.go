// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"errors"
	"strings"
	"testing"
)

func TestSemVerKey(t *testing.T) {
	tests := []struct{ in, want string }{
		{"1.2.3", "1.2.3"},
		{"0.0.0", "0.0.0"},
		{"16.5.2", "16.5.2"},
		{"1.2.3-rc.1", "1.2.3-rc.1"},
		{"1.2.3-0.alpha-x.01a", "1.2.3-0.alpha-x.01a"},
		{"1.2.3+build.7", "1.2.3"},
		{"1.2.3-beta+exp.sha.5114f85", "1.2.3-beta"},
	}
	for _, tt := range tests {
		got, err := SemVerKey(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("SemVerKey(%q) = %q, %v, want %q", tt.in, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", "v1.2.3", "=1.2.3", " 1.2.3", "1.2.3 ", "1.2", "1", "01.2.3", "1.02.3",
		"1.2.3-01", "1.2.3-", "1.2.3+", "1.2.3-a..b", "1.2.3+a+b", "1.2.3-\u00e9", "^1.2.3", "1.2.x", "latest",
		"1.2.3-" + strings.Repeat("a", maxSemVerLen)} {
		if got, err := SemVerKey(bad); !errors.Is(err, ErrSemVer) {
			t.Errorf("SemVerKey(%q) = %q, %v, want %v", bad, got, err, ErrSemVer)
		}
	}
}

func TestGoKey(t *testing.T) {
	for _, ok := range []string{"v0.62.0", "v1.2.3", "v2.0.0+incompatible", "v4.1.2-rc.1+incompatible",
		"v0.0.0-20191109021931-daa7c04131f5", "v1.2.4-0.20191109021931-daa7c04131f5"} {
		if got, err := GoKey(ok); err != nil || got != ok {
			t.Errorf("GoKey(%q) = %q, %v, want itself", ok, got, err)
		}
	}
	for _, bad := range []string{"", "2.0.0", "V2.0.0", "v1.2", "v1", "v1.2.3+meta", "v1.2.3+incompatible",
		"v0.1.0+incompatible", "v2.0.0+incompatible.1", " v1.2.3", "v01.2.3", "master", "vv1.2.3",
		"v1.2.3-" + strings.Repeat("a", maxSemVerLen)} {
		if got, err := GoKey(bad); !errors.Is(err, ErrGo) {
			t.Errorf("GoKey(%q) = %q, %v, want %v", bad, got, err, ErrGo)
		}
	}
}

// FuzzSemVerKeys checks that the keys of npm and Go are fixed points and never hold a space.
func FuzzSemVerKeys(f *testing.F) {
	for _, s := range []string{"1.2.3", "1.2.3-rc.1+b", "v2.0.0+incompatible", "v1.2.3", "=1.2.3"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, key := range []func(string) (string, error){SemVerKey, GoKey} {
			k, err := key(s)
			if err != nil {
				continue
			}
			if again, err := key(k); err != nil || again != k || strings.ContainsAny(k, " \t\r\n") {
				t.Fatalf("key of %q is %q, whose key is %q (%v)", s, k, again, err)
			}
		}
	})
}
