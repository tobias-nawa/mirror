// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"testing"

	"github.com/tobias-nawa/mirror/internal/version"
)

// pypiLayers sets the rules of PyPI on the layers of the examples.
func pypiLayers(l *Layers) {
	l.Type = TypeLayer{Kind: TypeWithCooldown, Normalize: NormalizePyPI, DenyKey: version.PEP440Key, ExactKey: version.PEP440Key}
}

// TestVersionKeys decides versions of requests whose spelling differs from the entry. The core passes the normal
// form, which the adapter reports, or any other spelling, and Decide turns it into the key. The policy compares
// keys, a deny entry without a local label also blocks the local variants, and an allow entry, an exemption, and a
// release match only the exact key. The publish time is in the cooldown, so only an entry gives another result.
func TestVersionKeys(t *testing.T) {
	deny := func(v string) func(*Layers) {
		return func(l *Layers) {
			pypiLayers(l)
			l.Mirror.Deny = []Entry{{Package: "requests", Version: v, Reason: "incident"}}
		}
	}
	allow := func(v string) func(*Layers) {
		return func(l *Layers) {
			pypiLayers(l)
			l.Mirror.Allow = []Entry{{Package: "requests", Version: v, Reason: "trusted"}}
		}
	}
	exempt := func(v string) func(*Layers) {
		return func(l *Layers) { pypiLayers(l); exemption("requests", v, "2026-12-31T00:00:00Z")(l) }
	}
	release := func(v string) func(*Layers) {
		return func(l *Layers) {
			pypiLayers(l)
			l.Global.AllowMalwareRelease = true
			l.Mirror.MalwareReleases = []Grant{{Package: "requests", Version: v, Owner: "o", Reason: "r",
				Expires: at("2026-12-31T00:00:00Z")}}
		}
	}
	tests := []struct {
		name    string
		layers  func(*Layers)
		version string
		listed  bool
		want    Code
	}{
		{"deny 1.0 blocks 1.0.0", deny("1.0"), "1.0.0", false, CodeDenyList},
		{"deny 1.0.0 blocks 1", deny("1.0.0"), "1", false, CodeDenyList},
		{"deny 1.0.0 blocks the normal form 1.0", deny("1.0.0"), "1.0", false, CodeDenyList},
		{"deny 1.0RC1 blocks 1.0rc1", deny("1.0RC1"), "1.0rc1", false, CodeDenyList},
		{"deny 1.0 blocks a local variant", deny("1.0"), "1.0+ubuntu.1", false, CodeDenyList},
		{"deny 1.0 does not block 1.0.1", deny("1.0"), "1.0.1", false, CodeCooldownActive},
		{"deny 1.0 does not block 1.0.post1", deny("1.0"), "1.0.post1", false, CodeCooldownActive},
		{"deny a local version blocks it", deny("1.0+ubuntu-01"), "1.0.0+ubuntu.1", false, CodeDenyList},
		{"deny a local version spares the release", deny("1.0+ubuntu.1"), "1.0", false, CodeCooldownActive},
		{"deny a local version spares another one", deny("1.0+ubuntu.1"), "1.0+ubuntu.2", false, CodeCooldownActive},
		{"allow 1.0 serves 1.0.0", allow("1.0"), "1.0.0", false, CodeAllowList},
		{"allow 1.0 does not serve a local variant", allow("1.0"), "1.0+x", false, CodeCooldownActive},
		{"exemption 1.0RC1 serves 1.0rc1", exempt("1.0RC1"), "1.0rc1", false, CodeExemption},
		{"exemption 1.0 does not serve a local variant", exempt("1.0"), "1.0+x", false, CodeCooldownActive},
		{"release 1.0 serves 1.0.0", release("1.0"), "1.0.0", true, CodeMalwareRelease},
		{"release 1.0 does not serve a local variant", release("1.0"), "1.0+x", true, CodeMalware},
		{"a version without a key blocks", pypiLayers, "latest", false, CodePolicyUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decideWith(t, tt.layers, func(in *Input) {
				in.Version = published("requests", tt.version, "2026-12-17T00:00:00Z")
				if tt.listed {
					in.Feed = listed()
					in.Version.Published = at("2020-01-01T00:00:00Z")
				}
			})
			if got.Code != tt.want {
				t.Fatalf("Decide = %+v, want code %q", got, tt.want)
			}
		})
	}
}

// TestSemVerAndGoKeys decides npm and Go versions by their strict keys. npm drops build metadata, so it never
// tells two versions apart; Go keeps "+incompatible", which a deny entry without it also blocks.
func TestSemVerAndGoKeys(t *testing.T) {
	tests := []struct {
		goType         bool
		entry, version string
		want           Code
	}{
		{false, "16.5.2", "16.5.2", CodeDenyList},
		{false, "16.5.2", "16.5.2+build.1", CodeDenyList},
		{false, "16.5.2+build.1", "16.5.2", CodeDenyList},
		{false, "16.5.2", "16.5.2-rc.1", CodeCooldownActive},
		{false, "16.5.2", "v16.5.2", CodePolicyUnavailable},
		{true, "v2.0.0", "v2.0.0", CodeDenyList},
		{true, "v2.0.0", "v2.0.0+incompatible", CodeDenyList},
		{true, "v2.0.0+incompatible", "v2.0.0", CodeCooldownActive},
		{true, "v2.0.0", "2.0.0", CodePolicyUnavailable},
	}
	for _, tt := range tests {
		got := decideWith(t, func(l *Layers) {
			if tt.goType {
				l.Type = goType()
			}
			l.Mirror.Deny = []Entry{{Package: "next", Version: tt.entry, Reason: "incident"}}
		}, func(in *Input) { in.Version.Version = tt.version })
		if got.Code != tt.want {
			t.Errorf("deny %q, version %q: Decide = %+v, want code %q", tt.entry, tt.version, got, tt.want)
		}
	}
}

// TestMergeRefusesLooseVersions refuses npm and Go entries in a spelling the client never sends: such an entry would
// load and block nothing.
func TestMergeRefusesLooseVersions(t *testing.T) {
	tests := []struct {
		goType bool
		entry  string
		want   error
	}{
		{false, "v1.2.3", version.ErrSemVer},
		{false, "=1.2.3", version.ErrSemVer},
		{false, " 1.2.3", version.ErrSemVer},
		{false, "1.2", version.ErrSemVer},
		{true, "2.0.0", version.ErrGo},
		{true, "v1.2", version.ErrGo},
		{true, "v1.2.3+meta", version.ErrGo},
	}
	for _, tt := range tests {
		l, _ := baseCase()
		if tt.goType {
			l.Type = goType()
		}
		l.Mirror.Deny = []Entry{{Package: "next", Version: tt.entry, Reason: "incident"}}
		if _, err := Merge(l); !errors.Is(err, tt.want) {
			t.Errorf("deny %q: Merge error = %v, want %v", tt.entry, err, tt.want)
		}
	}
}

func TestMergeVersionKeys(t *testing.T) {
	for _, drop := range []func(*TypeLayer){
		func(t *TypeLayer) { t.DenyKey = nil },
		func(t *TypeLayer) { t.ExactKey = nil },
	} {
		l, _ := baseCase()
		drop(&l.Type)
		if _, err := Merge(l); !errors.Is(err, errNoVersionKey) {
			t.Errorf("Merge without a version key: error = %v, want %v", err, errNoVersionKey)
		}
	}
	for _, change := range []func(*Layers){
		func(l *Layers) { l.Mirror.Deny = []Entry{{Package: "requests", Version: "latest", Reason: "r"}} },
		func(l *Layers) {
			l.Mirror.Allow = []Entry{{Package: "requests", Version: "1.0.dev.post1", Reason: "r"}}
		},
		exemption("requests", "not a version", "2026-12-31T00:00:00Z"),
	} {
		l, _ := baseCase()
		pypiLayers(&l)
		change(&l)
		if _, err := Merge(l); !errors.Is(err, version.ErrPEP440) {
			t.Errorf("Merge error = %v, want %v", err, version.ErrPEP440)
		}
	}
	l, _ := baseCase()
	pypiLayers(&l)
	l.Mirror.Deny = []Entry{{Package: "Requests", Version: "1.0.0", Reason: "r"}}
	p, err := Merge(l)
	if err != nil || len(p.deny.byName["requests"]) != 1 || p.deny.byName["requests"][0].Version != "1" {
		t.Fatalf("Merge = %+v, %v, want the entry requests 1", p.deny, err)
	}
}

func TestDecideEmptyVersionKey(t *testing.T) {
	empty := func(string) (string, error) { return "", nil }
	for _, set := range []func(*TypeLayer){
		func(t *TypeLayer) { t.DenyKey = empty },
		func(t *TypeLayer) { t.ExactKey = empty },
	} {
		got := decideWith(t, func(l *Layers) { set(&l.Type) }, nil)
		if got.Code != CodePolicyUnavailable {
			t.Fatalf("Decide = %+v, want code %q", got, CodePolicyUnavailable)
		}
	}
}
