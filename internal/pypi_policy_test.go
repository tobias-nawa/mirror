// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem/pypi"
	"github.com/tobias-nawa/mirror/internal/policy"
)

// TestPyPIWithPolicyNormalizer runs the PyPI adapter with the normalizer the core passes to it, the one of the
// policy, so a file name and a policy entry are matched by one rule. The adapter's own tests cannot import the
// policy package (docs/concepts/06-architecture.md, "Layer rules").
func TestPyPIWithPolicyNormalizer(t *testing.T) {
	a, err := pypi.New(pypi.Options{Normalize: policy.NormalizePyPI})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		path, pkg, version string
	}{
		{"simple/zope-interface/", "zope-interface", ""},
		{"files/zope-interface/zope.interface-5.0.0-cp39-cp39-manylinux2010_x86_64.whl", "zope-interface", "5.0.0"},
		{"files/python-dateutil/python_dateutil-2.9.0.post0-py2.py3-none-any.whl", "python-dateutil", "2.9.0.post0"},
		{"files/django/Django-5.2.tar.gz", "django", "5.2"},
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
	for _, path := range []string{"simple/Zope.Interface/", "files/django/Flask-1.0.tar.gz", "simple/caf\u00e9/"} {
		if _, err := a.Parse("GET", path, ""); err == nil {
			t.Errorf("Parse(%q) accepted the path", path)
		}
	}
}
