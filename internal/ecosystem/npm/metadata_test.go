// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

const (
	tOld = "2026-08-08T20:00:55.454Z"
	tNew = "2026-12-17T05:48:56.000Z"
)

func metadata(t *testing.T, f ecosystem.Fetcher, path string) (ecosystem.Metadata, error) {
	t.Helper()
	req, err := New().Parse("GET", path, corgi)
	if err != nil {
		t.Fatalf("Parse(%q): %v", path, err)
	}
	return New().Metadata(t.Context(), f, req)
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestMetadataDocument(t *testing.T) {
	f := newFakeFetcher()
	sha1Only := map[string]any{"tarball": "https://registry.example/esb/-/esb-0.4.0.tgz", "shasum": "ab"}
	sha1SRI := map[string]any{"tarball": "https://registry.example/esb/-/esb-0.5.0.tgz", "integrity": "sha1-q83vEjRWeJA="}
	f.docs["esb"] = pkgDoc(t, "esb", map[string]string{"latest": "0.3.0"}, nil,
		ver{v: "0.1.0", time: tOld},
		ver{v: "0.2.0", time: tNew, extra: map[string]any{"scripts": map[string]any{"postinstall": "node install.js"}}},
		ver{v: "0.3.0", time: "yesterday", extra: map[string]any{"hasInstallScript": true}},
		ver{v: "0.4.0", time: tOld, dist: sha1Only},
		ver{v: "0.5.0", dist: sha1SRI, extra: map[string]any{"scripts": map[string]any{"install": ""}}},
		ver{v: "0.6.0", time: tOld, extra: map[string]any{"version": "0.6.1"}},
	)
	md, err := metadata(t, f, "esb")
	if err != nil {
		t.Fatal(err)
	}
	if string(md.Raw) != f.docs["esb"] {
		t.Error("Raw is not the upstream document")
	}
	if !slices.Equal(f.accepts, []string{"application/json"}) {
		t.Errorf("Accept headers = %q, want the full form", f.accepts)
	}
	got := map[string]ecosystem.Version{}
	for _, v := range md.Versions {
		got[v.Version] = v
	}
	if len(got) != 5 {
		t.Fatalf("versions = %+v, want 0.1.0 to 0.5.0", md.Versions)
	}
	h, _ := sum("esb0.1.0")
	want := ecosystem.Version{Package: "esb", Version: "0.1.0", Published: mustTime(t, tOld), Files: []ecosystem.File{{
		Path: "esb/-/esb-0.1.0.tgz", Source: "https://registry.example/esb/-/esb-0.1.0.tgz",
		Hashes: []ecosystem.Hash{{Algorithm: HashSHA512, Value: h}},
	}}}
	if !versionEqual(got["0.1.0"], want) {
		t.Errorf("0.1.0 = %+v, want %+v", got["0.1.0"], want)
	}
	if !got["0.2.0"].InstallScript || !got["0.3.0"].InstallScript || got["0.1.0"].InstallScript ||
		got["0.5.0"].InstallScript {
		t.Error("install script flags are wrong")
	}
	if !got["0.3.0"].Published.IsZero() || !got["0.5.0"].Published.IsZero() {
		t.Error("an invalid or missing time must give the zero time")
	}
	if got["0.4.0"].Files[0].Hashes != nil || got["0.5.0"].Files[0].Hashes != nil {
		t.Error("a SHA-1 only version must have no hash")
	}
}

func versionEqual(a, b ecosystem.Version) bool {
	return a.Package == b.Package && a.Version == b.Version && a.Published.Equal(b.Published) &&
		a.InstallScript == b.InstallScript &&
		slices.EqualFunc(a.Files, b.Files, func(p, q ecosystem.File) bool {
			return p.Path == q.Path && p.Source == q.Source && slices.Equal(p.Hashes, q.Hashes)
		})
}

func TestMetadataScoped(t *testing.T) {
	f := newFakeFetcher()
	f.docs["@types%2fnode"] = pkgDoc(t, "@types/node", nil, nil, ver{v: "22.0.0", time: tOld})
	md, err := metadata(t, f, "@types/node/-/node-22.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	if len(md.Versions) != 1 || md.Versions[0].Files[0].Path != "@types/node/-/node-22.0.0.tgz" {
		t.Fatalf("Versions = %+v", md.Versions)
	}
}

func TestInstallScript(t *testing.T) {
	tests := []struct {
		extra string
		want  bool
	}{
		{`"scripts":{"test":"x"}`, false},
		{`"scripts":{"preinstall":"x"}`, true},
		{`"scripts":{"install":"x"}`, true},
		{`"scripts":{"postinstall":"x"}`, true},
		{`"scripts":{"postinstall":""}`, false},
		{`"scripts":{"postinstall":null}`, false},
		{`"scripts":{"postinstall":0}`, false},
		{`"scripts":{"postinstall":-0.0}`, false},
		{`"scripts":{"postinstall":1e999}`, true},
		{`"scripts":{"postinstall":[]}`, true},
		{`"scripts":{"postinstall":{}}`, true},
		{`"scripts":{"Postinstall":"x"}`, false},
		{`"scripts":"postinstall"`, false},
		{`"scripts":null`, false},
		{`"hasInstallScript":true`, true},
		{`"hasInstallScript":false`, false},
		{`"hasInstallScript":"yes"`, true},
		{`"HasInstallScript":true`, false},
		{`"gypfile":true`, true},
		{`"gypfile":false`, false},
		{`"bundleDependencies":["evil"],"dependencies":{"evil":"1.0.0"}`, true},
		{`"bundledDependencies":["evil"]`, true},
		{`"bundleDependencies":true`, true},
		{`"bundleDependencies":false`, false},
		{`"bundleDependencies":[]`, false},
		{`"_hasShrinkwrap":true`, true},
		{`"_hasShrinkwrap":false`, false},
		{`"dependencies":{"x":"github:attacker/x"}`, true},
		{`"optionalDependencies":{"x":"git+https://attacker.example/x.git"}`, true},
		{`"peerDependencies":{"x":"https://attacker.example/x.tgz"}`, true},
		{`"dependencies":{"x":"^1.2.3","y":"latest","z":"npm:@s/z@~2"}`, false},
		{`"devDependencies":{"x":"github:attacker/x"}`, false},
	}
	for _, tt := range tests {
		raw := `{"name":"p","version":"1.0.0","dist":{"tarball":"https://r.example/p.tgz"},` + tt.extra + `}`
		v, ok := readVersion([]byte(raw), "p", "1.0.0")
		if !ok || v.InstallScript != tt.want {
			t.Errorf("%s: ok %v, flag %v, want %v", tt.extra, ok, v.InstallScript, tt.want)
		}
	}
}

func TestExternalSources(t *testing.T) {
	tests := []struct {
		extra string
		want  bool
	}{
		{`"dependencies":{"a":"^1.0.0","b":"1.x || >=2.5.0 <3","c":"latest","d":"","e":"*","f":"1.0.0 - 2.0.0"}`,
			false},
		{`"dependencies":null`, false},
		{`"dependencies":{"a":"npm:b@^1"}`, false},
		{`"dependencies":{"a":"NPM:@s/b"}`, false},
		{`"dependencies":{"a":"github:u/r"}`, true},
		{`"dependencies":{"a":"u/r"}`, true},
		{`"dependencies":{"a":"git+ssh://git@host:u/r.git"}`, true},
		{`"dependencies":{"a":"https://h.example/a.tgz"}`, true},
		{`"dependencies":{"a":"file:../a"}`, true},
		{`"dependencies":{"a":"./a"}`, true},
		{`"dependencies":{"a":".a"}`, true},
		{`"dependencies":{"a":"a.tgz"}`, true},
		{`"dependencies":{"a":"a.TAR.GZ"}`, true},
		{`"dependencies":{"a":"a.tar"}`, true},
		{`"dependencies":{"a":"x.tarxgz"}`, true},
		{`"dependencies":{"a":"1.0.0.tar-gz"}`, true},
		{`"dependencies":{"a":"pkg.TAR_GZ"}`, true},
		{`"dependencies":{"a":"a.tarZgz"}`, true},
		{`"dependencies":{"a":"a.tar\u00e9gz"}`, true},
		{`"optionalDependencies":{"a":"x.tarxgz"}`, true},
		{`"optionalDependencies":{"a":"1.0.0.tar-gz"}`, true},
		{`"optionalDependencies":{"a":"pkg.TAR_GZ"}`, true},
		{`"optionalDependencies":{"a":"a.tarZgz"}`, true},
		{`"dependencies":{"a":"npm:b@` + "x.tarxgz" + `"}`, true},
		{`"dependencies":{"a":"tarxgz","b":"gz","c":"x.targz","d":"x.tarxxgz"}`, false},
		{`"dependencies":{"a":"c:\\a"}`, true},
		{`"dependencies":{"a":"npm:b@github:u/r"}`, true},
		{`"dependencies":{"a":"npm:b@npm:c@1"}`, true},
		{`"dependencies":{"a":"npm:../b"}`, true},
		{`"dependencies":{"a":"npm:"}`, true},
		{`"dependencies":{"a":1}`, true},
		{`"dependencies":["a"]`, true},
		{`"optionalDependencies":"x"`, true},
		{`"_hasShrinkwrap":true`, true},
		{`"_hasShrinkwrap":false`, false},
		{`"bundleDependencies":["a"]`, true},
		{`"bundledDependencies":["a"]`, true},
		{`"bundleDependencies":true`, true},
		{`"bundleDependencies":[]`, false},
		{`"bundleDependencies":[ ]`, false},
		{`"bundleDependencies":false`, false},
		{`"bundleDependencies":"a"`, true},
		{`"bundleDependencies":{}`, true},
		{`"devDependencies":{"a":"github:u/r"}`, false},
	}
	for _, tt := range tests {
		raw := `{"name":"p","version":"1.0.0","dist":{"tarball":"https://r.example/p.tgz"},` + tt.extra + `}`
		v, ok := readVersion([]byte(raw), "p", "1.0.0")
		if !ok || v.ExternalSources != tt.want || tt.want && !v.InstallScript {
			t.Errorf("%s: ok %v, external %v, flag %v, want %v", tt.extra, ok, v.ExternalSources, v.InstallScript,
				tt.want)
		}
	}
}

func TestSHA512Of(t *testing.T) {
	h, sri := sum("x")
	_, other := sum("y")
	tests := []struct {
		integrity string
		want      string
	}{
		{sri, h},
		{"sha1-q83vEjRWeJA= " + sri, h},
		{sri + "\t" + sri, h},
		{"sha384-abc " + sri, h},
		{"sha1-q83vEjRWeJA=", ""},
		{"", ""},
		{sri + " " + other, ""},
		{sri + "?opt", ""},
		{strings.TrimSuffix(sri, "=="), ""},
		{"sha512-" + strings.Repeat("A", 88), ""},
		{"SHA512-" + sri[7:], ""},
		{"sha512-" + strings.Repeat("!", 88), ""},
	}
	for _, tt := range tests {
		got, ok := sha512Of(tt.integrity)
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("sha512Of(%q) = %q, %v; want %q", tt.integrity, got, ok, tt.want)
		}
	}
}

func TestReadVersionRefused(t *testing.T) {
	tests := []struct{ name, raw, key string }{
		{"not semver key", `{"name":"p","version":"latest","dist":{"tarball":"https://r.example/p.tgz"}}`, "latest"},
		{"not object", `[]`, "1.0.0"},
		{"null", `null`, "1.0.0"},
		{"other version", `{"name":"p","version":"1.0.1","dist":{"tarball":"https://r.example/p.tgz"}}`, "1.0.0"},
		{"no name", `{"version":"1.0.0","dist":{"tarball":"https://r.example/p.tgz"}}`, "1.0.0"},
		{"other name", `{"name":"q","version":"1.0.0","dist":{"tarball":"https://r.example/p.tgz"}}`, "1.0.0"},
		{"no dist", `{"name":"p","version":"1.0.0"}`, "1.0.0"},
		{"dist not object", `{"name":"p","version":"1.0.0","dist":"x"}`, "1.0.0"},
		{"no tarball", `{"name":"p","version":"1.0.0","dist":{}}`, "1.0.0"},
		{"relative tarball", `{"name":"p","version":"1.0.0","dist":{"tarball":"/p.tgz"}}`, "1.0.0"},
		{"file tarball", `{"name":"p","version":"1.0.0","dist":{"tarball":"file:///etc/passwd"}}`, "1.0.0"},
		{"user info", `{"name":"p","version":"1.0.0","dist":{"tarball":"https://u:p` + "@" + `r.example/p.tgz"}}`,
			"1.0.0"},
		{"fragment", `{"name":"p","version":"1.0.0","dist":{"tarball":"https://r.example/p.tgz#"}}`, "1.0.0"},
		{"space", `{"name":"p","version":"1.0.0","dist":{"tarball":"https://r.example/p q.tgz"}}`, "1.0.0"},
		{"no host", `{"name":"p","version":"1.0.0","dist":{"tarball":"https:///p.tgz"}}`, "1.0.0"},
		{"case of key", `{"name":"p","Version":"1.0.0","dist":{"tarball":"https://r.example/p.tgz"}}`, "1.0.0"},
		{"long URL", `{"name":"p","version":"1.0.0","dist":{"tarball":"https://r.example/` +
			strings.Repeat("a", maxURLLen) + `"}}`, "1.0.0"},
	}
	for _, tt := range tests {
		if _, ok := readVersion([]byte(tt.raw), "p", tt.key); ok {
			t.Errorf("%s: readVersion accepted %s", tt.name, tt.raw)
		}
	}
}

func TestMetadataFile(t *testing.T) {
	f := newFakeFetcher()
	f.docs["p"] = pkgDoc(t, "p", nil, nil, ver{v: "1.0.0", time: tOld}, ver{v: "2.0.0", time: tNew},
		ver{v: "3.0.0", extra: map[string]any{"name": "q"}})
	md, err := metadata(t, f, "p/-/p-2.0.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	if len(md.Versions) != 1 || md.Versions[0].Version != "2.0.0" || !md.Versions[0].Published.Equal(mustTime(t, tNew)) {
		t.Fatalf("Versions = %+v", md.Versions)
	}
	_, err = metadata(t, f, "p/-/p-4.0.0.tgz")
	wantCode(t, err, ecosystem.CodeNotFound)
	_, err = metadata(t, f, "p/-/p-3.0.0.tgz")
	wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
}

func TestMetadataErrors(t *testing.T) {
	var many strings.Builder
	many.WriteString(`{"name":"p","versions":{`)
	for i := range maxVersions + 1 {
		if i > 0 {
			many.WriteByte(',')
		}
		many.WriteString(`"1.0.` + strconv.Itoa(i) + `":0`)
	}
	many.WriteString(`}}`)
	var times strings.Builder
	times.WriteString(`{"name":"p","time":{`)
	for i := range maxTimes + 1 {
		if i > 0 {
			times.WriteByte(',')
		}
		times.WriteString(`"` + strconv.Itoa(i) + `":"x"`)
	}
	times.WriteString(`}}`)
	good := `{"name":"p","versions":{"1.0.0":{"name":"p","version":"1.0.0","dist":{"tarball":"https://r.example/p.tgz"}}}}`
	tests := []struct {
		name, doc string
		err       error
		code      string
	}{
		{name: "not found", code: ecosystem.CodeNotFound},
		{name: "broken", err: errBroken},
		{name: "too many versions", doc: many.String(), code: ecosystem.CodeSizeLimit},
		{name: "too many times", doc: times.String(), code: ecosystem.CodeSizeLimit},
		{name: "no versions", doc: `{"name":"p","time":{"unpublished":{}}}`, code: ecosystem.CodeNotFound},
		{name: "no usable version", doc: `{"name":"p","versions":{"1.0.0":{}}}`,
			code: ecosystem.CodeUpstreamUnavailable},
		{name: "not JSON", doc: `<html>`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "array", doc: `[]`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "trailing data", doc: good + `{}`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "truncated", doc: good[:len(good)-1], code: ecosystem.CodeUpstreamUnavailable},
		{name: "no name", doc: `{"versions":{}}`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "other name", doc: `{"name":"q","versions":{}}`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "name not string", doc: `{"name":1,"versions":{}}`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "duplicate top key", doc: `{"name":"p","name":"p"}`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "duplicate version", doc: `{"name":"p","versions":{"1.0.0":{},"1.0.0":{}}}`,
			code: ecosystem.CodeUpstreamUnavailable},
		{name: "duplicate time", doc: `{"name":"p","time":{"1.0.0":"x","1.0.0":"y"}}`,
			code: ecosystem.CodeUpstreamUnavailable},
		{name: "bad name value", doc: `{"name":[}`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "bad version value", doc: `{"name":"p","versions":{"1.0.0":[}}`,
			code: ecosystem.CodeUpstreamUnavailable},
		{name: "bad time value", doc: `{"name":"p","time":{"1.0.0":[}}`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "bad other value", doc: `{"name":"p","x":[}`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "versions not object", doc: `{"name":"p","versions":[]}`, code: ecosystem.CodeUpstreamUnavailable},
		{name: "time not object", doc: `{"name":"p","time":"x"}`, code: ecosystem.CodeUpstreamUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeFetcher()
			if tt.doc != "" {
				f.docs["p"] = tt.doc
			}
			if tt.err != nil {
				f.errs["p"] = tt.err
			}
			_, err := metadata(t, f, "p")
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("error = %v, want %v", err, tt.err)
				}
				return
			}
			wantCode(t, err, tt.code)
		})
	}
}

func TestFetchSizeLimit(t *testing.T) {
	f := newFakeFetcher()
	f.docs["p"] = `{"name":"p","readme":"` + strings.Repeat("a", 100) + `"}`
	if _, err := fetch(t.Context(), f, "p", int64(len(f.docs["p"]))); err != nil {
		t.Fatal(err)
	}
	_, err := fetch(t.Context(), f, "p", 100)
	wantCode(t, err, ecosystem.CodeSizeLimit)
}

func TestMetadataBadRequest(t *testing.T) {
	_, err := New().Metadata(t.Context(), newFakeFetcher(), ecosystem.Request{Path: "p", Package: "q"})
	if err == nil {
		t.Fatal("Metadata accepted a request that Parse did not return")
	}
}
