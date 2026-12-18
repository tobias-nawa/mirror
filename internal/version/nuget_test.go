// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"errors"
	"strings"
	"testing"
)

// TestNuGetKey covers the examples of "Normalized version numbers" in the NuGet documentation and the case rule of
// the pre-release label.
func TestNuGetKey(t *testing.T) {
	tests := []struct{ in, want string }{
		{"1.00", "1.0.0"},
		{"1.01.1", "1.1.1"},
		{"1.00.0.1", "1.0.0.1"},
		{"1.0.0.0", "1.0.0"},
		{"1.0.01.0", "1.0.1"},
		{"1.0.7+r3456", "1.0.7"},
		{"1", "1.0.0"},
		{"13.0.3", "13.0.3"},
		{"14.0.1-beta2", "14.0.1-beta2"},
		{"1.0.0-Beta", "1.0.0-beta"},
		{"1.0.0-RC.1+Build.007", "1.0.0-rc.1"},
		{"1.0.0-0.x-y", "1.0.0-0.x-y"},
		{"1.0.0-alpha-1", "1.0.0-alpha-1"},
		{"2147483647.0.0", "2147483647.0.0"},
		{"0002147483647.0", "2147483647.0.0"},
		{"1.0.0+01", "1.0.0"},
		{"1.0.0-a-1.b--", "1.0.0-a-1.b--"},
		{"1.0.0--a", "1.0.0--a"},
	}
	for _, tt := range tests {
		got, err := NuGetKey(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("NuGetKey(%q) = %q, %v, want %q", tt.in, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", "1.2.3.4.5", "1..2", "1.", ".1", "1.0-", "1.0+", "1.0.0-rc.01", "1.0.0-a..b",
		"1.0.0+a..b", " 1.0", "1.0 ", "v1.0", "1.0.0-be_ta", "2147483648.0.0", "99999999999.0", "1.0.0-\u00e9",
		"1.0.0+a+b", "1.a", "1.0.0--1", "1.0.0-a.-01", "1.0.0--0", "-1.0", "latest", "[1.0,)",
		"1.0.0-" + strings.Repeat("a", maxNuGetLen), "1-" + strings.Repeat("a", maxNuGetLen-2)} {
		if got, err := NuGetKey(bad); !errors.Is(err, ErrNuGet) {
			t.Errorf("NuGetKey(%q) = %q, %v, want %v", bad, got, err, ErrNuGet)
		}
	}
}

// FuzzNuGetKey checks that a key is a fixed point, holds only the characters of a URL path segment, and has no upper
// case letter.
func FuzzNuGetKey(f *testing.F) {
	for _, s := range []string{"1.0", "1.00.0.1", "1.0.0-Beta+meta", "1.0.0-rc.01", "2147483648"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		k, err := NuGetKey(s)
		if err != nil {
			return
		}
		if again, err := NuGetKey(k); err != nil || again != k {
			t.Fatalf("key of %q is %q, whose key is %q (%v)", s, k, again, err)
		}
		if strings.ContainsFunc(k, func(r rune) bool {
			return !('0' <= r && r <= '9' || 'a' <= r && r <= 'z' || r == '.' || r == '-')
		}) {
			t.Fatalf("key of %q is %q", s, k)
		}
	})
}
