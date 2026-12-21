// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/version"
)

func TestNormalizeRPM(t *testing.T) {
	for _, name := range []string{"bash", "NetworkManager", "libstdc++", "python3.14-pip", "_x", "0ad",
		strings.Repeat("a", maxRPMName)} {
		if got, err := NormalizeRPM(name); err != nil || got != name {
			t.Errorf("NormalizeRPM(%q) = %q, %v, want it unchanged", name, got, err)
		}
	}
	for _, bad := range []string{"", ".a", "-a", "+a", "a b", "a/b", "a:b", "a~b", "caf\u00e9",
		strings.Repeat("a", maxRPMName+1)} {
		if got, err := NormalizeRPM(bad); !errors.Is(err, errRPMName) {
			t.Errorf("NormalizeRPM(%q) = %q, %v, want %v", bad, got, err, errRPMName)
		}
	}
}

// A deny entry for an RPM package blocks it with and without the epoch 0 written out, and a prefix entry covers
// the names that start with it. The type has no cooldown, so a young version is served.
func TestRPMEntries(t *testing.T) {
	tests := []struct {
		entry, entryVersion, version string
		code                         Code
	}{
		{"openssl", "1:3.5.1-2.fc44", "1:3.5.1-2.fc44", CodeDenyList},
		{"openssl", "3.5.1-2.fc44", "0:3.5.1-2.fc44", CodeDenyList},
		{"open*", "", "1:3.5.1-2.fc44", CodeDenyList},
		{"OpenSSL", "", "1:3.5.1-2.fc44", CodeOK},
		{"openssl", "3.5.1", "0:3.5.1-2.fc44", CodeOK},
	}
	for _, tt := range tests {
		l, in := baseCase()
		l.Type = TypeLayer{Kind: TypeWithoutCooldown, Normalize: NormalizeRPM, DenyKey: version.RPMKey,
			ExactKey: version.RPMKey, Deny: []Entry{{Package: tt.entry, Version: tt.entryVersion, Reason: "incident"}}}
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

// FuzzNormalizeRPM checks that a normalized name is a fixed point and holds only the characters rpmbuild accepts.
func FuzzNormalizeRPM(f *testing.F) {
	for _, s := range []string{"libstdc++", "a..b", "_x-Y.z", "+a", "caf\u00e9"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := NormalizeRPM(s)
		if err != nil {
			return
		}
		if again, err := NormalizeRPM(n); err != nil || again != n {
			t.Fatalf("NormalizeRPM(%q) = %q, which normalizes to %q (%v)", s, n, again, err)
		}
		if strings.ContainsFunc(n, func(r rune) bool { return r > '~' || r <= ' ' }) {
			t.Fatalf("NormalizeRPM(%q) = %q holds a byte outside printable ASCII", s, n)
		}
	})
}
