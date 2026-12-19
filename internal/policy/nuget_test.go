// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/version"
)

func TestNormalizeNuGet(t *testing.T) {
	tests := []struct{ in, want string }{
		{"Newtonsoft.Json", "newtonsoft.json"},
		{"System.Text.Json", "system.text.json"},
		{"_internal", "_internal"},
		{"My-Package_2", "my-package_2"},
		{"a", "a"},
		{"1", "1"},
		{strings.Repeat("A", maxNuGetID), strings.Repeat("a", maxNuGetID)},
	}
	for _, tt := range tests {
		if got, err := NormalizeNuGet(tt.in); err != nil || got != tt.want {
			t.Errorf("NormalizeNuGet(%q) = %q, %v, want %q", tt.in, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", ".a", "a.", "-a", "a-", "a..b", "a.-b", "a b", "a/b", "a+b", "..",
		"Gun\u0430.Forms", "caf\u00e9", strings.Repeat("a", maxNuGetID+1)} {
		if got, err := NormalizeNuGet(bad); !errors.Is(err, errNuGetName) {
			t.Errorf("NormalizeNuGet(%q) = %q, %v, want %v", bad, got, err, errNuGetName)
		}
	}
}

// A deny entry for a NuGet package blocks it in every spelling of the ID and the version, and a prefix entry
// covers the IDs that start with it.
func TestNuGetDenyEntryMeetsEverySpelling(t *testing.T) {
	tests := []struct {
		entry, entryVersion, pkg, version string
	}{
		{"Newtonsoft.Json", "13.0.3", "newtonsoft.json", "13.0.3"},
		{"newtonsoft.json", "13.0.3.0", "newtonsoft.json", "13.0.3"},
		{"NEWTONSOFT.JSON", "13.00.3+build", "newtonsoft.json", "13.0.3"},
		{"Acme.*", "", "acme.billing", "1.0.0-beta"},
		{"Acme.Billing", "1.0.0-Beta", "acme.billing", "1.0.0-beta"},
	}
	for _, tt := range tests {
		l, in := baseCase()
		l.Type = TypeLayer{Kind: TypeWithCooldown, Normalize: NormalizeNuGet, DenyKey: version.NuGetKey, ExactKey: version.NuGetKey,
			Deny: []Entry{{Package: tt.entry, Version: tt.entryVersion, Reason: "incident"}}}
		p, err := Merge(l)
		if err != nil {
			t.Fatalf("entry %q %q: %v", tt.entry, tt.entryVersion, err)
		}
		in.Policy = p
		in.Version = published(tt.pkg, tt.version, "2018-09-09T00:00:00Z")
		if d := Decide(in); d.Code != CodeDenyList {
			t.Errorf("entry %q %q, version %s %s: Decide = %+v, want deny-list", tt.entry, tt.entryVersion,
				tt.pkg, tt.version, d)
		}
	}
}

// FuzzNormalizeNuGet checks that a normalized ID is a fixed point and holds only lower-case ASCII letters, digits,
// and the characters . _ -.
func FuzzNormalizeNuGet(f *testing.F) {
	for _, s := range []string{"Newtonsoft.Json", "a..b", "Gun\u0430.Forms", "_x-Y.z"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := NormalizeNuGet(s)
		if err != nil {
			return
		}
		if again, err := NormalizeNuGet(n); err != nil || again != n {
			t.Fatalf("NormalizeNuGet(%q) = %q, which normalizes to %q (%v)", s, n, again, err)
		}
		if strings.ContainsFunc(n, func(r rune) bool {
			return !('a' <= r && r <= 'z' || '0' <= r && r <= '9' || r == '.' || r == '_' || r == '-')
		}) {
			t.Fatalf("NormalizeNuGet(%q) = %q", s, n)
		}
	})
}
