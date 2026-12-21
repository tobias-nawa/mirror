// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestParse(t *testing.T) {
	a := testAdapter(t)
	meta, file := ecosystem.KindMetadata, ecosystem.KindFile
	tests := []struct {
		path string
		kind ecosystem.Kind
		pkg  string
		form string
	}{
		{"dists/trixie/InRelease", meta, "", MediaRelease},
		{"dists/trixie/Release", meta, "", MediaRelease},
		{"dists/trixie/Release.gpg", meta, "", MediaSignature},
		{"InRelease", meta, "", MediaRelease},
		{"dists/trixie/main/binary-amd64/Packages.xz", file, IndexPackage, ""},
		{"dists/trixie/main/binary-amd64/by-hash/SHA256/" + strings.Repeat("a", 64), file, IndexPackage, ""},
		{"dists/trixie/main/i18n/Translation-en", file, IndexPackage, ""},
		{"debian/dists/trixie/main/Contents-amd64.gz", file, IndexPackage, ""},
		{"flat/Packages.gz", file, IndexPackage, ""},
		{"Sources", file, IndexPackage, ""},
		{"pool/main/a/apt/apt_3.0_amd64.deb", file, "", ""},
		{"pool/main/d/di/di_1_amd64.udeb", file, "", ""},
	}
	for _, tt := range tests {
		req, err := a.Parse("GET", tt.path, "")
		if err != nil || req.Kind != tt.kind || req.Package != tt.pkg || req.Form != tt.form || req.Path != tt.path {
			t.Errorf("Parse(%q) = %+v, %v", tt.path, req, err)
		}
	}
	for _, bad := range []string{"", "readme.txt", "dists/trixie", "flat/Contents-amd64",
		"pool/.deb", "pool/../x.deb", "pool//x.deb", "pool/a b.deb", "/pool/x.deb"} {
		_, err := a.Parse("GET", bad, "")
		wantCode(t, err, ecosystem.CodeNotFound)
	}
	if _, err := a.Parse("HEAD", "pool/x.deb", ""); err != nil {
		t.Errorf("HEAD: %v", err)
	}
	_, err := a.Parse("POST", "pool/x.deb", "")
	wantCode(t, err, ecosystem.CodeNotFound)
}

func TestReleaseDirs(t *testing.T) {
	tests := []struct {
		path string
		want []string
	}{
		{"dists/trixie/main/binary-amd64/Packages.gz",
			[]string{"dists/trixie/main/binary-amd64/", "dists/trixie/main/", "dists/trixie/"}},
		{"dists/trixie/main/binary-amd64/by-hash/SHA256/ab", []string{"dists/trixie/main/binary-amd64/by-hash/SHA256/",
			"dists/trixie/main/binary-amd64/by-hash/", "dists/trixie/main/binary-amd64/", "dists/trixie/main/",
			"dists/trixie/"}},
		{"dists/trixie/Contents-amd64", []string{"dists/trixie/"}},
		{"a/b/c/d/e/f/g/h/dists/s/x/y/z/v/w/u/t/Packages", []string{"a/b/c/d/e/f/g/h/dists/s/x/y/z/v/w/u/t/",
			"a/b/c/d/e/f/g/h/dists/s/x/y/z/v/w/u/", "a/b/c/d/e/f/g/h/dists/s/x/y/z/v/w/",
			"a/b/c/d/e/f/g/h/dists/s/x/y/z/v/", "a/b/c/d/e/f/g/h/dists/s/x/y/z/", "a/b/c/d/e/f/g/h/dists/s/x/y/"}},
		{"flat/Packages.gz", []string{"flat/"}},
		{"Packages", []string{""}},
		{"dists/x", nil},
		{"flat/Release.x", nil},
	}
	for _, tt := range tests {
		if got := releaseDirs(tt.path); !slices.Equal(got, tt.want) {
			t.Errorf("releaseDirs(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

func TestAdapterBasics(t *testing.T) {
	a := testAdapter(t)
	if a.Type() != "apt" || a.Rewrites() {
		t.Error("Type or Rewrites")
	}
	if err := a.Render(io.Discard, ecosystem.Request{}, ecosystem.Metadata{}, nil, ""); err == nil {
		t.Error("Render passed")
	}
	if _, err := New(Options{Normalize: normalize}); err == nil {
		t.Error("New without a version rule passed")
	}
	r := a.Refuse(ecosystem.Request{}, "hash-missing", "no \x1b[31mcolor")
	if r.Status != 403 || string(r.Body) != "hash-missing: no  [31mcolor\n" || r.ContentType != MediaRelease {
		t.Errorf("Refuse = %d %q %q", r.Status, r.Body, r.ContentType)
	}
}
