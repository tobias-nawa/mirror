// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"encoding/json"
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

// FuzzPageQueries feeds queries and tag lists to the checks of a page. A rebuilt query passes its check again
// unchanged, and an accepted tag list names only valid tags.
func FuzzPageQueries(f *testing.F) {
	f.Add("n=2&last=a", []byte(`{"name":"a","tags":["1"]}`))
	f.Add("artifactType=a%2Fb&page=2", []byte(`{"name":"a","Tags":["1"],"tags":[]}`))
	f.Fuzz(func(t *testing.T, query string, list []byte) {
		for _, check := range []func(string) (string, bool){pageQuery, referrerQuery} {
			if q, ok := check(query); ok {
				if again, ok := check(q); !ok || again != q {
					t.Fatalf("%q rebuilt as %q, then %q, %v", query, q, again, ok)
				}
			}
		}
		if sent, ok := checkTagList(list, "a"); ok {
			var l struct{ Tags []string }
			if err := json.Unmarshal(sent, &l); err != nil {
				t.Fatalf("sends %q, which is no JSON: %v", sent, err)
			}
			for _, tag := range l.Tags {
				if !tagPattern.MatchString(tag) {
					t.Fatalf("accepted the tag %q in %q", tag, list)
				}
			}
		}
	})
}
