// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/version"
)

func TestNormalizeAPT(t *testing.T) {
	for _, name := range []string{"bash", "libstdc++6", "python3.13-venv", "0ad", "g++", "a.",
		strings.Repeat("a", maxAPTName)} {
		if got, err := NormalizeAPT(name); err != nil || got != name {
			t.Errorf("NormalizeAPT(%q) = %q, %v, want it unchanged", name, got, err)
		}
	}
	for _, bad := range []string{"", "a", ".a", "-a", "+a", "Bash", "a b", "a/b", "a:b", "a_b", "a~b", "caf\u00e9",
		strings.Repeat("a", maxAPTName+1)} {
		if got, err := NormalizeAPT(bad); !errors.Is(err, errAPTName) {
			t.Errorf("NormalizeAPT(%q) = %q, %v, want %v", bad, got, err, errAPTName)
		}
	}
}

// A deny entry for a Debian package blocks it with and without the epoch 0 written out. The type has no cooldown,
// so a young version is served.
func TestAPTEntries(t *testing.T) {
	tests := []struct {
		entry, entryVersion, version string
		code                         Code
	}{
		{"openssl", "1:3.5.1-1", "1:3.5.1-1", CodeDenyList},
		{"openssl", "3.5.1-1", "0:3.5.1-1", CodeDenyList},
		{"open*", "", "0:3.5.1-1", CodeDenyList},
		{"openssl", "3.5.1", "0:3.5.1-1", CodeOK},
		{"libssl3", "", "0:3.5.1-1", CodeOK},
	}
	for _, tt := range tests {
		l, in := baseCase()
		l.Type = TypeLayer{Kind: TypeWithoutCooldown, Normalize: NormalizeAPT, DenyKey: version.DebKey,
			ExactKey: version.DebKey, Deny: []Entry{{Package: tt.entry, Version: tt.entryVersion, Reason: "incident"}}}
		p, err := Merge(l)
		if err != nil {
			t.Fatalf("entry %q %q: %v", tt.entry, tt.entryVersion, err)
		}
		in.Policy = p
		in.Version = published("openssl", tt.version, "2026-12-20T00:00:00Z")
		if d := Decide(in); d.Code != tt.code {
			t.Errorf("entry %q %q, version %s: Decide = %+v, want %s", tt.entry, tt.entryVersion, tt.version, d,
				tt.code)
		}
	}
}

// FuzzNormalizeAPT checks that a normalized name is a fixed point and holds only the characters of Debian Policy.
func FuzzNormalizeAPT(f *testing.F) {
	for _, s := range []string{"libstdc++6", "a..b", "Ab", "+a", "caf\u00e9"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := NormalizeAPT(s)
		if err != nil {
			return
		}
		if again, err := NormalizeAPT(n); err != nil || again != n {
			t.Fatalf("NormalizeAPT(%q) = %q, which normalizes to %q (%v)", s, n, again, err)
		}
		if strings.Trim(n, "abcdefghijklmnopqrstuvwxyz0123456789+-.") != "" {
			t.Fatalf("NormalizeAPT(%q) = %q holds a byte outside the rule", s, n)
		}
	})
}
