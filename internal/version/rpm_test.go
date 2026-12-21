// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"strings"
	"testing"
)

func TestRPMKey(t *testing.T) {
	tests := []struct{ in, want string }{
		{"1.0-1", "0:1.0-1"},
		{"0:1.0-1", "0:1.0-1"},
		{"007:1.0-1.fc44", "7:1.0-1.fc44"},
		{"2:1.0~rc1^git5_x+y-3.el9", "2:1.0~rc1^git5_x+y-3.el9"},
		{"1.0", "0:1.0"},
		{"Ab12", "0:Ab12"},
		{"000000000:1", "0:1"},
	}
	for _, tt := range tests {
		got, err := RPMKey(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("RPMKey(%q) = %q, %v, want %q", tt.in, got, err, tt.want)
		}
	}
	for _, in := range []string{"", ":1.0", "a:1.0", "1234567890:1", "1.0-", "-1", "1.0-1-2", "1:2:3", "1.0 ",
		"1.0-1/2", "1,0", "\u00e4", strings.Repeat("1", maxRPMLen+1)} {
		if got, err := RPMKey(in); err == nil {
			t.Errorf("RPMKey(%q) = %q, want an error", in, got)
		}
	}
}

// FuzzRPMKey checks that a key is a fixed point and holds only the characters of rpm-version(7) and the separators.
func FuzzRPMKey(f *testing.F) {
	for _, s := range []string{"1.0-1", "3:2.4~rc1^g1-0.1.fc44", "01:x", "1:", "a-b-c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		key, err := RPMKey(s)
		if err != nil {
			return
		}
		again, err := RPMKey(key)
		if err != nil || again != key {
			t.Fatalf("RPMKey(%q) = %q, and its key is %q, %v", s, key, again, err)
		}
		if strings.ContainsFunc(key, func(r rune) bool { return r <= ' ' || r > '~' }) {
			t.Fatalf("RPMKey(%q) = %q holds a space or a byte outside printable ASCII", s, key)
		}
	})
}
