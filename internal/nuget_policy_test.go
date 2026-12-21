// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem/nuget"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/version"
)

// newNuGet returns the NuGet adapter with the rules the core passes to it, the ones of the policy. The adapter's own
// tests cannot import the policy package or the version package (docs/concepts/06-architecture.md, "Layer rules").
func newNuGet(t *testing.T) *nuget.Adapter {
	t.Helper()
	a, err := nuget.New(nuget.Options{Normalize: policy.NormalizeNuGet, VersionKey: version.NuGetKey})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestNuGetWithPolicyRules(t *testing.T) {
	t.Parallel()
	a := newNuGet(t)
	tests := []struct {
		path, pkg, version string
	}{
		{"flat/newtonsoft.json/index.json", "newtonsoft.json", ""},
		{"registration/system.text.json/index.json", "system.text.json", ""},
		{"flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg", "newtonsoft.json", "13.0.3"},
		{"flat/a/1.0.0.1/a.1.0.0.1.nupkg", "a", "1.0.0.1"},
		{"flat/a/1.0.0-rc.1/a.1.0.0-rc.1.nupkg", "a", "1.0.0-rc.1"},
	}
	for _, tt := range tests {
		req, err := a.Parse("GET", tt.path, "")
		if err != nil {
			t.Fatalf("Parse(%q): %v", tt.path, err)
		}
		if req.Package != tt.pkg || req.Version != tt.version {
			t.Errorf("Parse(%q) = %s %s, want %s %s", tt.path, req.Package, req.Version, tt.pkg, tt.version)
		}
		if n, err := policy.NormalizeNuGet(req.Package); err != nil || n != req.Package {
			t.Errorf("the policy does not take %q as a normalized ID", req.Package)
		}
	}
	for _, path := range []string{"flat/Newtonsoft.Json/index.json", "flat/a/1.0/a.1.0.nupkg",
		"flat/a/1.0.0.0/a.1.0.0.0.nupkg", "flat/a/1.0.0-RC/a.1.0.0-RC.nupkg", "flat/gun\u0430.forms/index.json",
		"flat/a/1.0.0-rc.01/a.1.0.0-rc.01.nupkg"} {
		if _, err := a.Parse("GET", path, ""); err == nil {
			t.Errorf("Parse(%q) accepted the path", path)
		}
	}
}

// TestNuGetDenyEntryMeetsEveryPath decides the versions of .nupkg paths against a deny entry written in another
// spelling of the ID and the version.
func TestNuGetDenyEntryMeetsEveryPath(t *testing.T) {
	t.Parallel()
	a := newNuGet(t)
	l := policy.Layers{Global: policy.DefaultGlobal(), Type: policy.TypeLayer{Kind: policy.TypeWithCooldown,
		Normalize: policy.NormalizeNuGet, DenyKey: version.NuGetKey, ExactKey: version.NuGetKey,
		Deny: []policy.Entry{{Package: "Acme.Billing", Version: "1.0-Beta+build.7", Reason: "incident"}}}}
	p, err := policy.Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		version string
		want    policy.Code
	}{
		{"1.0.0-beta", policy.CodeDenyList},
		{"1.0.0", policy.CodeOK},
		{"1.0.0-beta.1", policy.CodeOK},
	}
	for _, tt := range tests {
		path := "flat/acme.billing/" + tt.version + "/acme.billing." + tt.version + ".nupkg"
		req, err := a.Parse("GET", path, "")
		if err != nil {
			t.Fatalf("Parse(%q): %v", path, err)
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
			t.Errorf("%s: Decide = %+v, want code %q", path, d, tt.want)
		}
	}
}
