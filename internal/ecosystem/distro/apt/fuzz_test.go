// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// FuzzParse checks that a path Parse takes is a clean path and that each kind keeps its form.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"dists/trixie/InRelease", "dists/trixie/Release.gpg", "flat/Packages.gz",
		"dists/trixie/main/binary-amd64/by-hash/SHA256/ab", "pool/main/a/apt/apt_3_amd64.deb", "a/../b.deb", ".deb",
		"dists/"} {
		f.Add(s)
	}
	a, err := New(Options{Normalize: normalize, VersionKey: versionKey})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, path string) {
		req, err := a.Parse("GET", path, "")
		if err != nil {
			return
		}
		if distro.CheckPath(path) != nil || req.Path != path {
			t.Fatalf("Parse(%q) took an unclean path: %+v", path, req)
		}
		_, name := splitPath(path)
		switch {
		case req.Kind == ecosystem.KindMetadata:
			if !strings.HasPrefix(name, "Release") && name != inReleaseName || req.Form == "" {
				t.Fatalf("Parse(%q) = %+v", path, req)
			}
		case req.Package == IndexPackage:
			if len(releaseDirs(path)) == 0 {
				t.Fatalf("Parse(%q) = %+v, an index without a Release folder", path, req)
			}
		case !isPackageFile(name) || req.Package != "":
			t.Fatalf("Parse(%q) = %+v", path, req)
		}
	})
}

// FuzzRelease checks that every entry parseRelease keeps is a clean path with a checksum of the right length,
// and that every by-hash checksum points to an entry that has it.
func FuzzRelease(f *testing.F) {
	text := releaseText("Valid-Until: Tue, 29 Dec 2026 00:00:00 UTC\n", file{"main/binary-amd64/Packages", nil})
	f.Add(text)
	f.Add(clearsign(text))
	f.Add([]byte("SHA256:\n " + strings.Repeat("a", 64) + " 1 ../x\n"))
	f.Add([]byte("SHA256:\n " + strings.Repeat("a", 64) + " 1 x\n " + strings.Repeat("b", 64) + " 2 x\n"))
	f.Add([]byte("Date: Tue, 29 Dec 2026 00:00:00 CET\nValid-Until: Tue, 29 Dec 2026 00:00:00 +0000\n"))
	f.Add([]byte(armorSigned + "\n\n- Suite: a\n" + armorSignature + "\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		rel, err := parseRelease(raw)
		if err != nil {
			return
		}
		if len(rel.entries) > maxReleaseEntries {
			t.Fatalf("%d entries", len(rel.entries))
		}
		if rel.date.Location() != time.UTC || rel.validUntil.Location() != time.UTC {
			t.Fatalf("a date not in UTC: %v, %v", rel.date, rel.validUntil)
		}
		for p, e := range rel.entries {
			if distro.CheckPath(p) != nil || !goodEntry(e) {
				t.Fatalf("entry %q = %+v", p, e)
			}
		}
		for h, paths := range rel.byHash {
			for _, p := range paths {
				if e := rel.entries[p]; e.sha256 != h && e.sha512 != h {
					t.Fatalf("by-hash %s names %q, which has %+v", h, p, e)
				}
			}
		}
	})
}

// FuzzPackages checks that every file of a Packages index is a clean path, that a named package has a name and a
// version, and that a checksum is hex of its length.
func FuzzPackages(f *testing.F) {
	h := strings.Repeat("a", 64)
	f.Add(packagesText(deb{"demo", "1.0-1", "pool/demo.deb", h}, deb{"demo", "2", "pool/demo.deb", h}))
	f.Add([]byte("Package: a\nFilename: x.deb\nSHA256: " + h + "\n \n\nFilename: ../y.deb\n"))
	f.Add([]byte("Package: a\r\nTag: x\r\n y\r\ntag: z\r\n"))
	a, err := New(Options{Normalize: normalize, VersionKey: versionKey})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		idx, err := a.parsePackages(bytes.NewReader(raw), sum(raw))
		if err != nil {
			return
		}
		for p, pf := range idx.files {
			if distro.CheckPath(p) != nil {
				t.Fatalf("file %q is not a clean path", p)
			}
			if (pf.name == "") != (pf.version == "") {
				t.Fatalf("file %q = %+v", p, pf)
			}
			if pf.sha256 != "" && (len(pf.sha256) != 64 || !isHex(pf.sha256)) ||
				pf.sha512 != "" && (len(pf.sha512) != 128 || !isHex(pf.sha512)) {
				t.Fatalf("file %q = %+v", p, pf)
			}
		}
	})
}

// goodEntry reports whether e has a checksum, every checksum has its length, and the size is not negative.
func goodEntry(e entry) bool {
	if e.sha256 == "" && e.sha512 == "" || e.size < 0 {
		return false
	}
	return (e.sha256 == "" || len(e.sha256) == 64) && (e.sha512 == "" || len(e.sha512) == 128)
}
