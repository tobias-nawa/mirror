// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem/pypi"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/version"
)

// newPyPI returns the PyPI adapter with the rules the core passes to it, the ones of the policy, so a file name and
// a policy entry are matched by one rule. The adapter's own tests cannot import the policy package or the version
// package (docs/concepts/06-architecture.md, "Layer rules").
func newPyPI(t *testing.T) *pypi.Adapter {
	t.Helper()
	a, err := pypi.New(pypi.Options{Normalize: policy.NormalizePyPI, VersionKey: version.PEP440Key,
		VersionNormal: version.PEP440Normal})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestPyPIWithPolicyRules(t *testing.T) {
	t.Parallel()
	a := newPyPI(t)
	tests := []struct {
		path, pkg, version string
	}{
		{"simple/zope-interface/", "zope-interface", ""},
		{"files/zope-interface/zope.interface-5.0.0-cp39-cp39-manylinux2010_x86_64.whl", "zope-interface", "5.0.0"},
		{"files/python-dateutil/python_dateutil-2.9.0.post0-py2.py3-none-any.whl", "python-dateutil", "2.9.0.post0"},
		{"files/django/Django-5.2.tar.gz", "django", "5.2"},
		{"files/foo-bar/foo-bar-1.0-1.tar.gz", "foo-bar", "1.0.post1"},
		{"files/foo/foo-1.0RC1+Local_01-py3-none-any.whl", "foo", "1.0rc1+local.1"},
	}
	for _, tt := range tests {
		req, err := a.Parse("GET", tt.path, "")
		if err != nil {
			t.Fatalf("Parse(%q): %v", tt.path, err)
		}
		if req.Package != tt.pkg || req.Version != tt.version {
			t.Errorf("Parse(%q) = %s %s, want %s %s", tt.path, req.Package, req.Version, tt.pkg, tt.version)
		}
		if n, err := policy.NormalizePyPI(req.Package); err != nil || n != req.Package {
			t.Errorf("the policy does not take %q as a normalized name", req.Package)
		}
	}
	for _, path := range []string{"simple/Zope.Interface/", "files/django/Flask-1.0.tar.gz", "simple/caf\u00e9/",
		"files/foo/foo-1.0-.tar.gz"} {
		if _, err := a.Parse("GET", path, ""); err == nil {
			t.Errorf("Parse(%q) accepted the path", path)
		}
	}
}

// TestPyPIDenyEntryMeetsEverySpelling decides the versions the adapter reads from file names, in their normal form,
// against a deny entry written in another spelling: "1.0" blocks the files of 1.0.0 and of its local variants, and
// nothing else.
func TestPyPIDenyEntryMeetsEverySpelling(t *testing.T) {
	t.Parallel()
	a := newPyPI(t)
	l := policy.Layers{Global: policy.DefaultGlobal(), Type: policy.TypeLayer{Kind: policy.TypeWithCooldown,
		Normalize: policy.NormalizePyPI, DenyKey: version.PEP440Key, ExactKey: version.PEP440Key,
		Deny: []policy.Entry{{Package: "Foo", Version: "1.0", Reason: "incident"}}}}
	p, err := policy.Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		filename string
		want     policy.Code
	}{
		{"foo-1.0.0-py3-none-any.whl", policy.CodeDenyList},
		{"foo-1.tar.gz", policy.CodeDenyList},
		{"foo-1.0+01-py3-none-any.whl", policy.CodeDenyList},
		{"foo-1.0.1-py3-none-any.whl", policy.CodeOK},
		{"foo-1.0.post1.tar.gz", policy.CodeOK},
	}
	for _, tt := range tests {
		req, err := a.Parse("GET", "files/foo/"+tt.filename, "")
		if err != nil {
			t.Fatalf("Parse(%q): %v", tt.filename, err)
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
			t.Errorf("%s (version %s): Decide = %+v, want code %q", tt.filename, req.Version, d, tt.want)
		}
	}
}
