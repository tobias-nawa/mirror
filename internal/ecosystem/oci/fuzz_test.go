// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"slices"
	"strings"
	"testing"
)

// FuzzParse feeds request paths to Parse. Whatever it accepts must be rebuilt byte for byte from the checked
// values, so no byte of the client reaches an upstream request unchecked.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"library/alpine/manifests/3", "a/blobs/" + digestA, "a/tags/list",
		"a/referrers/" + digestA, "a/../b/manifests/x", "a/manifests/x\x00", "a%2fb/manifests/x"} {
		f.Add(s)
	}
	a := New()
	f.Fuzz(func(t *testing.T, path string) {
		req, err := a.Parse("GET", path, "")
		if err != nil {
			return
		}
		tg, err := parsePath(path)
		if err != nil || tg.path() != path || req.Package != tg.repo || req.Path != path {
			t.Fatalf("Parse accepted %q, which rebuilds as %q (%v)", path, tg.path(), err)
		}
		// A ":" appears only in "sha256:" of a digest.
		if strings.ContainsAny(path, "\x00\\%?# ") || strings.Count(path, ":") > 1 {
			t.Fatalf("accepted %q", path)
		}
		for _, seg := range strings.Split(path, "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("accepted %q", path)
			}
		}
	})
}

// FuzzMediaType feeds manifests to MediaType. Whatever it accepts names one of the served media types.
func FuzzMediaType(f *testing.F) {
	f.Add([]byte(`{"schemaVersion":2,"mediaType":"` + MediaOCIManifest + `"}`))
	f.Add([]byte(`{"schemaVersion":2,"mediaType":"text/html"}`))
	f.Add([]byte(`{"schemaVersion":2.0,"mediaType":null}`))
	a := New()
	f.Fuzz(func(t *testing.T, manifest []byte) {
		mt, err := a.MediaType(manifest)
		if err == nil && !slices.Contains(mediaTypes, mt) {
			t.Fatalf("MediaType(%q) = %q", manifest, mt)
		}
	})
}
