// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// FuzzParse feeds request paths to Parse. Whatever it accepts must be rebuilt byte for byte from the checked
// values, and no accepted path can climb out of the upstream URL or carry a byte outside the layout.
func FuzzParse(f *testing.F) {
	for _, s := range []string{guavaDir + metadataName, guavaDir + metadataName + ".sha1", guavaJar,
		guavaJar + ".sha512", guavaDir + "33.4.0-jre/guava-33.4.0-jre-sources.jar.asc", "a/b/../maven-metadata.xml",
		"g/a/1.0-SNAPSHOT/a-1.0-SNAPSHOT.jar", "g/a/1/a-1.jar.sha1.md5", "g/a/1/a-1-x.y.tar.gz", "g/a/1/a-1.\x00"} {
		f.Add(s)
	}
	a := newAdapter(f)
	f.Fuzz(func(t *testing.T, path string) {
		req, err := a.Parse("GET", path, "")
		if err != nil {
			var ee *ecosystem.Error
			if !errors.As(err, &ee) || ee.Code != ecosystem.CodeNotFound {
				t.Fatalf("Parse(%q) failed with %v", path, err)
			}
			return
		}
		tg, pkg, err := a.parsePath(path)
		if err != nil || tg.path() != path || pkg != req.Package || req.Path != path || pkg != tg.name() {
			t.Fatalf("Parse accepted %q, which rebuilds as %q (%v)", path, tg.path(), err)
		}
		checkAccepted(t, path, tg, req)
	})
}

// checkAccepted fails on an accepted path that has an empty, "." or ".." segment, a byte outside the layout, or a
// snapshot, or whose request has the wrong kind or form.
func checkAccepted(t *testing.T, path string, tg target, req ecosystem.Request) {
	t.Helper()
	for _, seg := range strings.Split(path, "/") {
		if seg == "" || seg == "." || seg == ".." {
			t.Fatalf("accepted %q with the segment %q", path, seg)
		}
	}
	if strings.ContainsAny(path, "\x00\\%?#: ") || isSnapshot(req.Version) {
		t.Fatalf("accepted %q", path)
	}
	if (req.Kind == ecosystem.KindFile) != (tg.ep == epFile) || (tg.sum != "") != (req.Form == MediaText) {
		t.Fatalf("%q parsed as %+v", path, req)
	}
}

// FuzzMetadata feeds maven-metadata.xml files to the parser and the renderer. The answer must parse again, list
// only versions of the upstream file that are not hidden, each once, and name served versions in latest and release.
func FuzzMetadata(f *testing.F) {
	f.Add([]byte(guavaMetadata), "33.8.0-jre")
	f.Add([]byte(pluginsMetadata), "")
	f.Add([]byte(`<metadata><groupId>g</groupId><artifactId>a</artifactId><versioning><release>&lt;</release>`+
		`<versions><version>1</version><version>1</version><version>2-SNAPSHOT</version></versions></versioning>`+
		`<plugins><plugin><prefix>p</prefix><artifactId>a</artifactId></plugin></plugins></metadata>`), "1")
	f.Add([]byte(`<!DOCTYPE m [<!ENTITY a "b">]><metadata/>`), "")
	a := newAdapter(f)
	f.Fuzz(func(t *testing.T, raw []byte, hide string) {
		doc, err := parseMetadata(raw, "g", "a")
		if err != nil {
			return
		}
		var versions []ecosystem.Version
		for _, v := range a.served(doc.versions) {
			versions = append(versions, ecosystem.Version{Package: "g:a", Version: v})
		}
		req := ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "g:a", Path: "g/a/" + metadataName, Form: MediaXML}
		var b bytes.Buffer
		err = a.Render(&b, req, ecosystem.Metadata{Raw: raw, Versions: versions}, map[string]bool{hide: true}, mirrorBase)
		if err != nil {
			if b.Len() != 0 || !errors.Is(err, ecosystem.ErrHidden) {
				t.Fatalf("Render wrote %d bytes and returned %v", b.Len(), err)
			}
			return
		}
		checkRendered(t, a, doc, b.Bytes(), hide)
	})
}

// checkRendered parses the answer again and compares it with the upstream document.
func checkRendered(t *testing.T, a *Adapter, up document, out []byte, hide string) {
	t.Helper()
	got, err := parseMetadata(out, "g", "a")
	if err != nil {
		t.Fatalf("the answer does not parse: %v\n%s", err, out)
	}
	listed := make(map[string]bool)
	for _, v := range up.versions {
		listed[v] = true
	}
	seen := make(map[string]bool)
	for _, v := range got.versions {
		if v == hide || !listed[v] || seen[v] || !versionChars(v) || isSnapshot(v) {
			t.Fatalf("the answer lists %q\n%s", v, out)
		}
		seen[v] = true
	}
	if len(got.versions) > 0 && (!seen[got.latest] || !seen[got.release]) ||
		len(got.versions) == 0 && got.hasVersioning {
		t.Fatalf("latest %q or release %q is not listed\n%s", got.latest, got.release, out)
	}
	checkPlugins(t, got.plugins)
}

func checkPlugins(t *testing.T, plugins []plugin) {
	t.Helper()
	for _, p := range plugins {
		if !idChars(p.prefix, true) || !artifactID(p.artifactID) {
			t.Fatalf("the answer has the plugin %+v", p)
		}
	}
}

// FuzzSum feeds checksum files to parseSum. A digest it returns is lower-case hex of the length of the algorithm
// and appears in the file.
func FuzzSum(f *testing.F) {
	f.Add([]byte("99129f16442844f6a4a11ae22fbbee40b14d774f  junit.jar\n"), HashSHA1)
	f.Add([]byte("MD5 (x) = 1f40fb782a4f2cf78f161d32670f7a3a"), "md5")
	f.Add([]byte(jar880S512), HashSHA512)
	f.Fuzz(func(t *testing.T, body []byte, alg string) {
		got, err := parseSum(body, alg)
		if err != nil {
			return
		}
		if len(got) != hexLen[alg] || strings.ToLower(got) != got ||
			!strings.Contains(strings.ToLower(string(body)), got) {
			t.Fatalf("parseSum(%q, %q) = %q", body, alg, got)
		}
	})
}
