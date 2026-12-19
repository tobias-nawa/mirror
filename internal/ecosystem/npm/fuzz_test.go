// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// FuzzParse feeds request paths to Parse. An accepted path names a checked package, and a tarball path is exactly
// the path mirror writes for that name and version, so no byte of the client reaches the upstream unchecked.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"left-pad", "@types/node", "left-pad/-/left-pad-1.3.0.tgz",
		"@types/node/-/node-22.0.0-rc.1.tgz", "JSONStream", "-/v1/search", "@a/b/-/c-1.0.0.tgz", "..", "a/../b",
		"a\x00b", "@x/y/-/y-1.0.0+b.tgz"} {
		f.Add(s, corgi)
	}
	a := New()
	f.Fuzz(func(t *testing.T, path, accept string) {
		req, err := a.Parse("GET", path, accept)
		if err != nil {
			return
		}
		if !checkName(req.Package) || req.Path != path {
			t.Fatalf("Parse(%q) = %+v", path, req)
		}
		if strings.ContainsAny(path, "\x00\\%? #") || strings.Contains(path, "/../") {
			t.Fatalf("accepted %q", path)
		}
		switch req.Kind {
		case ecosystem.KindFile:
			if _, ok := parseVersion(req.Version); !ok || tarballPath(req.Package, req.Version) != path {
				t.Fatalf("tarball %q parsed as %+v", path, req)
			}
		case ecosystem.KindMetadata:
			if req.Package != path || req.Form != FormFull && req.Form != FormAbbreviated {
				t.Fatalf("document %q parsed as %+v", path, req)
			}
		default:
			t.Fatalf("kind %d", req.Kind)
		}
	})
}

// FuzzParseVersion checks that every accepted version is canonical: it equals its own formatted form and orders
// equal to itself only.
func FuzzParseVersion(f *testing.F) {
	for _, s := range []string{"1.2.3", "1.0.0-rc.1", "01.0.0", "1.0.0+b", "9007199254740992.0.0"} {
		f.Add(s, "1.0.0")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		va, okA := parseVersion(a)
		vb, okB := parseVersion(b)
		if !okA || !okB {
			return
		}
		if strings.ContainsAny(a, "+ /") {
			t.Fatalf("accepted %q", a)
		}
		if (compare(va, vb) == 0) != (a == b) || compare(va, vb) != -compare(vb, va) {
			t.Fatalf("compare(%q, %q) = %d", a, b, compare(va, vb))
		}
	})
}

// FuzzSHA512Of feeds integrity values to the parser. An accepted value is a hex SHA-512.
func FuzzSHA512Of(f *testing.F) {
	_, sri := sum("x")
	for _, s := range []string{sri, "sha1-abc " + sri, sri + "?x", "sha512-", "sha512-" + sri[7:20]} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, integrity string) {
		h, ok := sha512Of(integrity)
		if ok && (len(h) != 2*sha512Size || strings.Trim(h, "0123456789abcdef") != "") {
			t.Fatalf("sha512Of(%q) = %q", integrity, h)
		}
	})
}

// FuzzDocument feeds package documents to the parser and renders the result in both forms. The answer must be
// one JSON object that lists only versions of the metadata, points every tarball to mirror, has every tag on a
// listed version, and holds no top-level member outside the allowed ones.
func FuzzDocument(f *testing.F) {
	_, i1 := sum("p1.0.0")
	v1 := `{"name":"p","version":"1.0.0","dist":{"tarball":"https://r.example/p.tgz","integrity":"` + i1 + `"}}`
	f.Add(`{"name":"p","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":`+v1+`},"time":{"1.0.0":"`+tOld+`"}}`,
		"1.0.0")
	f.Add(`{"name":"p","versions":{"1.0.0":`+v1+`,"2.0.0":{}},"stagedVersions":{},"time":{"modified":"x"}}`, "")
	f.Add(`{"name":"p","versions":{"1.0.0":`+v1+`}} {}`, "")
	f.Add(`{"name":"p","name":"q"}`, "")
	f.Fuzz(func(t *testing.T, raw, hide string) {
		d, err := parseDoc([]byte(raw), "p")
		if err != nil {
			return
		}
		md := ecosystem.Metadata{Raw: []byte(raw), Versions: d.versions}
		for _, v := range d.versions {
			if v.Package != "p" || len(v.Files) != 1 || v.Files[0].Path != tarballPath("p", v.Version) ||
				!validTarballURL(v.Files[0].Source) {
				t.Fatalf("version %+v", v)
			}
		}
		for _, form := range []string{FormFull, FormAbbreviated} {
			checkRender(t, md, form, map[string]bool{hide: true})
		}
	})
}

func checkRender(t *testing.T, md ecosystem.Metadata, form string, hidden map[string]bool) {
	t.Helper()
	req := ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "p", Path: "p", Form: form}
	var b bytes.Buffer
	err := New().Render(&b, req, md, hidden, base)
	if errors.Is(err, ecosystem.ErrHidden) || err != nil {
		if b.Len() != 0 {
			t.Fatalf("Render wrote %d bytes and returned %v", b.Len(), err)
		}
		return
	}
	var out struct {
		Versions map[string]struct{ Dist struct{ Tarball string } }
		DistTags map[string]string `json:"dist-tags"`
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(b.Bytes(), &out) != nil || json.Unmarshal(b.Bytes(), &top) != nil {
		t.Fatalf("Render wrote invalid JSON: %s", b.String())
	}
	checkListed(t, out.Versions, out.DistTags, shownVersions(md, "p", hidden))
	for k := range top {
		if !allowedTop(k, form) {
			t.Fatalf("member %q in the %s form", k, form)
		}
	}
}

// checkListed fails when a listed version was not shown, its tarball is not on mirror, or a tag points to a
// version that is not listed.
func checkListed(t *testing.T, versions map[string]struct{ Dist struct{ Tarball string } }, tags map[string]string,
	show map[string]shown) {
	t.Helper()
	for k, v := range versions {
		if _, ok := show[k]; !ok || !strings.HasPrefix(v.Dist.Tarball, "https://mirror.example:6477/npm/main/p/-/") {
			t.Fatalf("listed %q with tarball %q", k, v.Dist.Tarball)
		}
	}
	for tag, v := range tags {
		if _, ok := versions[v]; !ok {
			t.Fatalf("tag %q points to %q, which is not listed", tag, v)
		}
	}
}

func allowedTop(k, form string) bool {
	switch k {
	case "versions", "dist-tags", "name":
		return true
	case "time":
		return form == FormFull
	case "modified":
		return form == FormAbbreviated
	}
	return fullMembers[k] && form == FormFull
}

// FuzzRegistrySpec feeds dependency specs to registrySpec. An accepted spec outside an alias holds no character
// that npm-package-arg reads as a folder, a file, git, or a URL.
func FuzzRegistrySpec(f *testing.F) {
	for _, s := range []string{"^1.2.3", "latest", "npm:@s/b@~2", "github:u/r", "u/r", "file:.", "a.tgz", ".x",
		"npm:b@npm:c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, spec string) {
		if !registrySpec(spec) {
			return
		}
		rest, alias := cutPrefixFold(spec, "npm:")
		if alias {
			if strings.ContainsAny(rest[min(len(rest), 1):], ":\\") {
				t.Fatalf("accepted alias %q", spec)
			}
			return
		}
		l := strings.ToLower(strings.TrimSpace(spec))
		if strings.ContainsAny(spec, ":/\\") || strings.HasPrefix(l, ".") || strings.HasSuffix(l, ".tgz") ||
			strings.HasSuffix(l, ".tar") {
			t.Fatalf("accepted %q", spec)
		}
	})
}
