// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// FuzzParse checks that a path Parse takes is a clean path and that each kind keeps its form.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"repodata/repomd.xml", "a/repodata/repomd.xml.asc", "repodata/x-primary.xml.gz",
		"Packages/d/demo-1-1.noarch.rpm", "a/../b.rpm", ".rpm", "repodata/"} {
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
		switch {
		case req.Kind == ecosystem.KindMetadata:
			if !strings.Contains(path, "repodata/repomd.xml") || req.Form == "" {
				t.Fatalf("Parse(%q) = %+v", path, req)
			}
		case req.Package == RepodataPackage:
			if !strings.Contains(path, repodataDir) {
				t.Fatalf("Parse(%q) = %+v", path, req)
			}
		case !strings.HasSuffix(path, rpmSuffix) || req.Package != "":
			t.Fatalf("Parse(%q) = %+v", path, req)
		}
	})
}

// FuzzRepomd checks that every file parseRepomd keeps is a plain name in repodata/.
func FuzzRepomd(f *testing.F) {
	h := strings.Repeat("a", 64)
	f.Add(repomdXML(data{typ: "primary", href: "repodata/p.xml.gz", alg: HashSHA256, sum: h, openAlg: HashSHA256,
		openSum: h}))
	f.Add([]byte(`<repomd><data type="primary"><location xml:base="http://x/" href="repodata/p"/></data></repomd>`))
	f.Add([]byte(`<repomd><data type="a"><location href="repodata/../x"/></data></repomd>`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		md, err := parseRepomd(raw)
		if err != nil {
			return
		}
		for name, e := range md.byName {
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") ||
				e.Location.Href != repodataDir+name || e.Location.based() {
				t.Fatalf("parseRepomd kept %q: %+v", name, e)
			}
		}
		if _, ok := md.byName[md.primary]; md.primary != "" && !ok {
			t.Fatalf("the primary %q is not among the files", md.primary)
		}
	})
}

// FuzzPrimary checks that an index entry has a name and version the rules take or neither and no checksum, and only
// checksums the core can check.
func FuzzPrimary(f *testing.F) {
	h := strings.Repeat("1", 64)
	f.Add(primaryXML(pkg{name: "demo", ver: "1", rel: "1", href: "a.rpm", sum: h},
		pkg{name: "x", epoch: "1", ver: "2", rel: "3", href: "b.rpm", alg: HashSHA512, sum: h + h}))
	f.Add(primaryXML(pkg{name: "far", ver: "1", rel: "1", href: "c.rpm", sum: h, base: "http://x/"}))
	f.Add([]byte(`<metadata><package type="rpm"><name>a</name><version ver="1" rel="1"/></package></metadata>`))
	f.Add([]byte(`<metadata><!-- <x> --><package type="rpm"><name><![CDATA[a]]></name></package></metadata>`))
	a, err := New(Options{Normalize: normalize, VersionKey: versionKey})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		idx, err := a.parsePrimary(bytes.NewReader(raw), HashSHA256, sum(raw))
		if err != nil {
			return
		}
		for href, p := range idx.files {
			if href == "" || (p.name == "") != (p.version == "") || p.name == "" && p.sum != "" {
				t.Fatalf("index entry %q: %+v", href, p)
			}
			if p.sum != "" {
				if _, _, ok := (checksum{Type: p.alg, Value: p.sum}).hash(); !ok {
					t.Fatalf("index entry %q has a checksum the core cannot check: %+v", href, p)
				}
			}
		}
	})
}
