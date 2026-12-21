// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"strings"
	"testing"
)

func TestDebKey(t *testing.T) {
	tests := []struct{ in, want string }{
		{"1.0-1", "0:1.0-1"},
		{"0:1.0-1", "0:1.0-1"},
		{"007:2.36.1-8+deb12u1", "7:2.36.1-8+deb12u1"},
		{"1:9.2p1-2ubuntu0.1~24.04", "1:9.2p1-2ubuntu0.1~24.04"},
		{"1.2-3-4", "0:1.2-3-4"},
		{"20240101", "0:20240101"},
		{"Ab12", "0:Ab12"},
	}
	for _, tt := range tests {
		got, err := DebKey(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("DebKey(%q) = %q, %v, want %q", tt.in, got, err, tt.want)
		}
	}
	for _, in := range []string{"", ":1.0", "a:1.0", "1234567890:1", "1.0-", "-1", "1:2:3", "1.0 ", "1.0_1",
		"1.0-1/2", "1,0", "1.0-1:2", "\u00e4", strings.Repeat("1", maxDebLen+1)} {
		if got, err := DebKey(in); err == nil {
			t.Errorf("DebKey(%q) = %q, want an error", in, got)
		}
	}
}

// FuzzDebKey checks that a key is a fixed point and holds only the characters of Debian Policy 5.6.12 and the
// separators.
func FuzzDebKey(f *testing.F) {
	for _, s := range []string{"1.0-1", "1:2.36-8+deb12u1", "01:x", "1:", "a-b-c", "1.0~rc1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		key, err := DebKey(s)
		if err != nil {
			return
		}
		again, err := DebKey(key)
		if err != nil || again != key {
			t.Fatalf("DebKey(%q) = %q, and its key is %q, %v", s, key, again, err)
		}
		if strings.Trim(key, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.+~-:") != "" {
			t.Fatalf("DebKey(%q) = %q holds a byte outside the rule", s, key)
		}
	})
}
