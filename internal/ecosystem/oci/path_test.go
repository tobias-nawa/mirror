// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// digestA is a valid sha256 digest for the tests.
var digestA = "sha256:" + strings.Repeat("a", 64)

func TestParse(t *testing.T) {
	cases := []struct {
		path     string
		kind     ecosystem.Kind
		pkg, ver string
		form     string
	}{
		{"library/alpine/manifests/3.20", ecosystem.KindMetadata, "library/alpine", "3.20", ecosystem.FormManifest},
		{"library/alpine/manifests/" + digestA, ecosystem.KindFile, "library/alpine", digestA, ecosystem.FormManifest},
		{"library/alpine/blobs/" + digestA, ecosystem.KindFile, "library/alpine", digestA, "application/octet-stream"},
		{"library/alpine/tags/list", ecosystem.KindMetadata, "library/alpine", "", "application/json"},
		{"library/alpine/referrers/" + digestA, ecosystem.KindMetadata, "library/alpine", digestA, MediaOCIIndex},
		{"a/blobs/b/manifests/latest", ecosystem.KindMetadata, "a/blobs/b", "latest", ecosystem.FormManifest},
		{"pause/manifests/_x", ecosystem.KindMetadata, "pause", "_x", ecosystem.FormManifest},
		{"a.b__c--d/e_f/manifests/sha256-x.sig", ecosystem.KindMetadata, "a.b__c--d/e_f", "sha256-x.sig",
			ecosystem.FormManifest},
	}
	a := New()
	for _, c := range cases {
		for _, m := range []string{"GET", "HEAD"} {
			req, err := a.Parse(m, c.path, "")
			if err != nil || req.Kind != c.kind || req.Package != c.pkg || req.Version != c.ver || req.Form != c.form ||
				req.Path != c.path {
				t.Errorf("Parse(%s %q) = %+v, %v", m, c.path, req, err)
			}
		}
	}
}

func TestParseRefuses(t *testing.T) {
	long := strings.Repeat("a", maxName+1)
	for _, p := range []string{"", "manifests/latest", "a/manifests/", "a/manifests", "/manifests/x", "A/manifests/x",
		"a//b/manifests/x", "a/manifests/-x", "a/manifests/" + strings.Repeat("t", 129), "a/blobs/latest",
		"a/blobs/sha512:" + strings.Repeat("a", 128), "a/blobs/sha256:" + strings.Repeat("A", 64),
		"a/blobs/sha256:" + strings.Repeat("a", 63), "a/referrers/latest", "a/uploads/x", "a/tags/list/",
		long + "/manifests/x", "a/../b/manifests/x", "a/manifests/x y", "a/_catalog", "-a/manifests/x",
		"a/manifests/sha256:" + strings.Repeat("g", 64)} {
		_, err := New().Parse("GET", p, "")
		var e *ecosystem.Error
		if !errors.As(err, &e) || e.Code != ecosystem.CodeNotFound {
			t.Errorf("Parse(%q) = %v, want not-found", p, err)
		}
	}
	if _, err := New().Parse("PUT", "a/manifests/x", ""); err == nil {
		t.Error("a PUT was parsed")
	}
}

func TestAdapter(t *testing.T) {
	a := New()
	if a.Type() != "oci" || a.Rewrites() {
		t.Errorf("type %q, rewrites %v", a.Type(), a.Rewrites())
	}
	if err := a.Render(nil, ecosystem.Request{}, ecosystem.Metadata{}, nil, ""); err == nil {
		t.Error("Render rendered")
	}
	if h := a.FileHosts("registry-1.docker.io"); len(h) != 1 || a.FileHosts("dhi.io") != nil {
		t.Errorf("file hosts %v", h)
	}
	if h := a.TokenRealms("registry-1.docker.io"); len(h) != 1 || h[0] != "auth.docker.io" ||
		a.TokenRealms("dhi.io") != nil {
		t.Errorf("token realms %v", h)
	}
}
