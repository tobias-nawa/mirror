// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"strings"
	"testing"
)

// TestPEP440Key covers every rule of "Normalization" in PEP 440, with its own examples, and the equality rules of
// the release and the local label.
func TestPEP440Key(t *testing.T) {
	tests := []struct{ in, want string }{
		{"1.0", "1"},
		{"1.0.0", "1"},
		{"0.0", "0"},
		{"1.10", "1.10"},
		{"1.1RC1", "1.1rc1"},
		{"00", "0"},
		{"09000", "9000"},
		{"1.0+foo0100", "1+foo0100"},
		{"1.0+01", "1+1"},
		{"1.0+ubuntu-1", "1+ubuntu.1"},
		{"1.0+Ubuntu_01", "1+ubuntu.1"},
		{"1.1.a1", "1.1a1"},
		{"1.1-a1", "1.1a1"},
		{"1.0a.1", "1a1"},
		{"1.1alpha1", "1.1a1"},
		{"1.1beta2", "1.1b2"},
		{"1.1c3", "1.1rc3"},
		{"1.0pre4", "1rc4"},
		{"1.0preview4", "1rc4"},
		{"1.2a", "1.2a0"},
		{"1.2-post2", "1.2.post2"},
		{"1.2post2", "1.2.post2"},
		{"1.2.post-2", "1.2.post2"},
		{"1.0-r4", "1.post4"},
		{"1.0rev4", "1.post4"},
		{"1.2.post", "1.2.post0"},
		{"1.0-1", "1.post1"},
		{"1.2-dev2", "1.2.dev2"},
		{"1.2dev2", "1.2.dev2"},
		{"1.2.dev", "1.2.dev0"},
		{"v1.0", "1"},
		{"V1.0", "1"},
		{" 1.0\n", "1"},
		{"0!1.0", "1"},
		{"01!1.0", "1!1"},
		{"1!2.0.0.Preview-3.REV.DEV7+Ub_001", "1!2rc3.post0.dev7+ub.1"},
		{"2.9.0.post0", "2.9.post0"},
	}
	for _, tt := range tests {
		got, err := PEP440Key(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("PEP440Key(%q) = %q, %v, want %q", tt.in, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", "1.0-", "latest", "1..0", "1.0+", "1.0+a..b", "vv1.0", "1.0.dev.post1", "1!",
		"a1", "1.0_", "1.0+local+x", "1.0.*", "1" + strings.Repeat("0", maxLen)} {
		if got, err := PEP440Key(bad); err == nil {
			t.Errorf("PEP440Key(%q) = %q, want an error", bad, got)
		}
	}
}

// FuzzPEP440Key feeds version strings to PEP440Key. A key is its own key and has no upper case.
func FuzzPEP440Key(f *testing.F) {
	for _, s := range []string{"1.0", "v1.0RC1", "1!2.0.post1.dev2+Local-01", "1.0-1", "09.00", "1.0-", " 1.0 "} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		k, err := PEP440Key(s)
		if err != nil {
			return
		}
		again, err := PEP440Key(k)
		if err != nil || again != k || strings.ToLower(k) != k {
			t.Fatalf("PEP440Key(%q) = %q, whose key is %q (%v)", s, k, again, err)
		}
	})
}
