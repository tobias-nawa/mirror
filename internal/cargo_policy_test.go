// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem/cargo"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/version"
)

// newCargo returns the Cargo adapter with the rules the core passes to it, the ones of the policy, so a request
// and a policy entry are matched by one rule. The adapter's own tests cannot import the policy package or the
// version package (docs/concepts/06-architecture.md, "Layer rules").
func newCargo(t *testing.T) *cargo.Adapter {
	t.Helper()
	a, err := cargo.New(cargo.Options{Normalize: policy.NormalizeCargo, VersionKey: version.SemVerKey})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestCargoWithPolicyRules(t *testing.T) {
	t.Parallel()
	a := newCargo(t)
	tests := []struct {
		path, pkg, version string
	}{
		{"se/rd/serde_json", "serde-json", ""},
		{"3/s/syn", "syn", ""},
		{"crates/Serde_JSON/1.0.0/download", "serde-json", "1.0.0"},
		{"crates/foo-bar/1.0.0-rc.1+build.5/download", "foo-bar", "1.0.0-rc.1+build.5"},
	}
	for _, tt := range tests {
		req, err := a.Parse("GET", tt.path, "")
		if err != nil {
			t.Fatalf("Parse(%q): %v", tt.path, err)
		}
		if req.Package != tt.pkg || req.Version != tt.version {
			t.Errorf("Parse(%q) = %s %s, want %s %s", tt.path, req.Package, req.Version, tt.pkg, tt.version)
		}
		if n, err := policy.NormalizeCargo(req.Package); err != nil || n != req.Package {
			t.Errorf("the policy does not take %q as a normalized name", req.Package)
		}
	}
	for _, path := range []string{"Se/rd/Serde_json", "crates/foo/1.0/download", "crates/1x/1.0.0/download",
		"crates/foo/01.0.0/download"} {
		if _, err := a.Parse("GET", path, ""); err == nil {
			t.Errorf("Parse(%q) accepted the path", path)
		}
	}
}

// TestCargoDenyEntryMeetsEverySpelling decides the crate names the adapter reads from requests against a deny
// entry written as Foo_Bar 1.0.0: every spelling of the name, and the version with build metadata, is blocked.
func TestCargoDenyEntryMeetsEverySpelling(t *testing.T) {
	t.Parallel()
	a := newCargo(t)
	l := policy.Layers{Global: policy.DefaultGlobal(), Type: policy.TypeLayer{Kind: policy.TypeCargo,
		Normalize: policy.NormalizeCargo, DenyKey: version.SemVerKey, ExactKey: version.SemVerKey,
		Deny: []policy.Entry{{Package: "Foo_Bar", Version: "1.0.0", Reason: "incident"}}}}
	p, err := policy.Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		path string
		want policy.Code
	}{
		{"crates/foo-bar/1.0.0/download", policy.CodeDenyList},
		{"crates/foo_bar/1.0.0/download", policy.CodeDenyList},
		{"crates/Foo_Bar/1.0.0+extra/download", policy.CodeDenyList},
		{"crates/foo-bar/1.0.1/download", policy.CodeOK},
	}
	for _, tt := range tests {
		req, err := a.Parse("GET", tt.path, "")
		if err != nil {
			t.Fatalf("Parse(%q): %v", tt.path, err)
		}
		d := policy.Decide(policy.Input{
			Now:          now,
			Confirmation: policy.Confirmation{Held: true, MaxAge: policy.DefaultConfirmationMaxAge},
			Policy:       p,
			Feed:         policy.Feed{Status: policy.FeedNotListed, ReadAt: now.Add(-time.Hour)},
			Version: policy.Version{Package: req.Package, Version: req.Version, Hash: policy.HashMatch,
				PublishedKnown: true, Published: now.AddDate(-1, 0, 0)},
		})
		if d.Code != tt.want {
			t.Errorf("%s: Decide = %+v, want code %q", tt.path, d, tt.want)
		}
	}
}
