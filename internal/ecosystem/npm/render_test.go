// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

const base = "https://mirror.example:6477/npm/main/"

// renderDoc parses doc as the answer to path with accept and renders it with hidden.
func renderDoc(t *testing.T, doc, path, accept string, hidden map[string]bool) (map[string]json.RawMessage, error) {
	t.Helper()
	f := newFakeFetcher()
	name := path
	f.docs[source(name)] = doc
	a := New()
	req, err := a.Parse("GET", path, accept)
	if err != nil {
		t.Fatal(err)
	}
	md, err := a.Metadata(t.Context(), f, req)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := a.Render(&b, req, md, hidden, base); err != nil {
		if b.Len() != 0 {
			t.Fatalf("Render wrote %d bytes and returned %v", b.Len(), err)
		}
		return nil, err
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(b.Bytes(), &out); err != nil {
		t.Fatalf("Render wrote invalid JSON: %v\n%s", err, b.String())
	}
	return out, nil
}

func decode[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return v
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func TestRenderFull(t *testing.T) {
	doc := pkgDoc(t, "@acme/p", map[string]string{"latest": "2.0.0", "next": "3.0.0-rc.2", "old": "1.0.0"},
		map[string]any{"_attachments": map[string]any{"x": 1}, "stagedVersions": map[string]any{},
			"policyRestrictions": map[string]any{}, "license": "MIT"},
		ver{v: "1.0.0", time: tOld}, ver{v: "1.1.0", time: tOld}, ver{v: "2.0.0", time: tNew},
		ver{v: "3.0.0-rc.1", time: tOld}, ver{v: "3.0.0-rc.2", time: tNew},
		ver{v: "1.2.0", time: tOld, dist: map[string]any{"tarball": "https://r.example/x.tgz"}},
	)
	out, err := renderDoc(t, doc, "@acme/p", "application/json", map[string]bool{"2.0.0": true, "3.0.0-rc.2": true})
	if err != nil {
		t.Fatal(err)
	}
	wantKeys := []string{"_id", "dist-tags", "license", "name", "readme", "time", "versions"}
	if got := keys(out); !slices.Equal(got, wantKeys) {
		t.Errorf("members = %v, want %v", got, wantKeys)
	}
	versions := decode[map[string]map[string]any](t, out["versions"])
	if got := keys(versions); !slices.Equal(got, []string{"1.0.0", "1.1.0", "3.0.0-rc.1"}) {
		t.Errorf("versions = %v", got)
	}
	v := versions["1.1.0"]
	dist := v["dist"].(map[string]any)
	if dist["tarball"] != "https://mirror.example:6477/npm/main/@acme/p/-/p-1.1.0.tgz" {
		t.Errorf("tarball = %v", dist["tarball"])
	}
	_, integrity := sum("@acme/p1.1.0")
	if dist["integrity"] != integrity || dist["shasum"] == nil || v["main"] != "index.js" || v["_npmUser"] == nil {
		t.Errorf("version 1.1.0 = %v", v)
	}
	tags := decode[map[string]string](t, out["dist-tags"])
	if want := map[string]string{"latest": "1.1.0", "next": "3.0.0-rc.1", "old": "1.0.0"}; !mapsEqual(tags, want) {
		t.Errorf("dist-tags = %v, want %v", tags, want)
	}
	times := decode[map[string]string](t, out["time"])
	if got := keys(times); !slices.Equal(got, []string{"1.0.0", "1.1.0", "3.0.0-rc.1", "created", "modified"}) {
		t.Errorf("time = %v", got)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestRenderAbbreviated(t *testing.T) {
	doc := pkgDoc(t, "p", map[string]string{"latest": "1.0.0"}, nil,
		ver{v: "1.0.0", time: tOld, extra: map[string]any{"scripts": map[string]any{"install": "node-gyp rebuild"},
			"dependencies": map[string]any{"a": "^1.0.0"}, "readme": "long", "os": []string{"linux"}}},
		ver{v: "0.9.0", time: tOld, extra: map[string]any{"hasInstallScript": false,
			"bundleDependencies": []string{"a"}, "dependencies": map[string]any{"a": "github:u/a"}}},
	)
	out, err := renderDoc(t, doc, "p", corgi, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := keys(out); !slices.Equal(got, []string{"dist-tags", "modified", "name", "versions"}) {
		t.Errorf("members = %v", got)
	}
	versions := decode[map[string]map[string]any](t, out["versions"])
	v := versions["1.0.0"]
	if got := keys(v); !slices.Equal(got, []string{"dependencies", "dist", "hasInstallScript", "name", "os",
		"version"}) {
		t.Errorf("version fields = %v", got)
	}
	if v["hasInstallScript"] != true {
		t.Error("hasInstallScript is not true")
	}
	if _, ok := versions["0.9.0"]["hasInstallScript"]; ok {
		t.Error("a version without install scripts states hasInstallScript")
	}
	if m := decode[string](t, out["modified"]); m != "2026-12-01T00:00:00.000Z" {
		t.Errorf("modified = %q", m)
	}
}

func TestRenderHidden(t *testing.T) {
	doc := pkgDoc(t, "p", map[string]string{"latest": "1.0.0"}, nil,
		ver{v: "1.0.0", time: tNew}, ver{v: "0.1.0", dist: map[string]any{"tarball": "https://r.example/p.tgz"}})
	_, err := renderDoc(t, doc, "p", corgi, map[string]bool{"1.0.0": true})
	if !errors.Is(err, ecosystem.ErrHidden) {
		t.Fatalf("error = %v, want ErrHidden", err)
	}
}

func TestRenderLatestFallback(t *testing.T) {
	doc := pkgDoc(t, "p", map[string]string{"latest": "not-a-version", "beta": "x"}, nil,
		ver{v: "1.0.0", time: tOld}, ver{v: "1.5.0", time: tOld}, ver{v: "2.0.0-rc.1", time: tOld})
	out, err := renderDoc(t, doc, "p", corgi, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tags := decode[map[string]string](t, out["dist-tags"]); !mapsEqual(tags, map[string]string{"latest": "1.5.0"}) {
		t.Errorf("dist-tags = %v", tags)
	}
}

// Each case must fail for its own reason: the documents carry dist-tags, so a case does not stop at a missing
// object before it reaches the check it names.
func TestRenderErrors(t *testing.T) {
	f := newFakeFetcher()
	f.docs["p"] = pkgDoc(t, "p", map[string]string{"latest": "1.0.0"}, nil, ver{v: "1.0.0", time: tOld})
	a := New()
	req, _ := a.Parse("GET", "p", "")
	md, err := a.Metadata(t.Context(), f, req)
	if err != nil {
		t.Fatal(err)
	}
	other := md
	other.Raw = []byte(pkgDoc(t, "p", map[string]string{"latest": "2.0.0"}, nil, ver{v: "2.0.0", time: tOld}))
	broken := md
	broken.Raw = []byte(`{"name":"p","versions":{"1.0.0":{"dist":"x"}}}`)
	notHex := md
	notHex.Versions = slices.Clone(md.Versions)
	notHex.Versions[0].Files = []ecosystem.File{{Path: "p/-/p-1.0.0.tgz",
		Hashes: []ecosystem.Hash{{Algorithm: HashSHA512, Value: strings.Repeat("x", 128)}}}}
	file, _ := a.Parse("GET", "p/-/p-1.0.0.tgz", "")
	noForm := req
	noForm.Form = ""
	tests := []struct {
		name string
		req  ecosystem.Request
		md   ecosystem.Metadata
		base string
		want string
	}{
		{"file request", file, md, base, "a tarball is a file"},
		{"no form", noForm, md, base, "no form"},
		{"bad request", ecosystem.Request{Path: "p", Package: "q", Form: FormFull}, md, base, "does not match"},
		{"relative base", req, md, "/npm/main", "base is not"},
		{"other scheme", req, md, "ftp://mirror.example/npm/main", "base is not"},
		{"metadata of another document", req, other, base, "does not belong to this document"},
		{"broken version object", req, broken, base, "version object"},
		{"not JSON", req, ecosystem.Metadata{Raw: []byte("x"), Versions: md.Versions}, base, "invalid character"},
		{"hash not hex", req, notHex, base, "not hex"},
		{"bad name value", req, withRaw(md, `{"name":[`), base, "EOF"},
		{"bad version value", req, withRaw(md, `{"name":"p","versions":{"1.0.0":[}}`), base, "invalid character"},
		{"bad tag value", req, withRaw(md, `{"name":"p","dist-tags":{"latest":[}}`), base, "invalid character"},
		{"tags not object", req, withRaw(md, `{"name":"p","dist-tags":[]}`), base, "not a JSON object"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b bytes.Buffer
			err := a.Render(&b, tt.req, tt.md, nil, tt.base)
			if err == nil || errors.Is(err, ecosystem.ErrHidden) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want one that says %q", err, tt.want)
			}
			if b.Len() != 0 {
				t.Fatalf("Render wrote %q", b.String())
			}
		})
	}
}

func TestShownVersions(t *testing.T) {
	h, _ := sum("x")
	file := func(path string, hashes ...ecosystem.Hash) []ecosystem.File {
		return []ecosystem.File{{Path: path, Hashes: hashes}}
	}
	good := ecosystem.Hash{Algorithm: HashSHA512, Value: h}
	md := ecosystem.Metadata{Versions: []ecosystem.Version{
		{Package: "p", Version: "1.0.0", Files: file("p/-/p-1.0.0.tgz", good)},
		{Package: "p", Version: "1.1.0", Files: file("p/-/p-1.1.0.tgz")},
		{Package: "p", Version: "1.2.0", Files: file("p/-/p-1.2.0.tgz", ecosystem.Hash{Algorithm: "sha1", Value: "ab"})},
		{Package: "p", Version: "1.3.0", Files: file("p/-/p-1.3.0.tgz", good)},
		{Package: "q", Version: "1.4.0", Files: file("p/-/p-1.4.0.tgz", good)},
		{Package: "p", Version: "1.5.0", Files: file("p/-/p-1.0.0.tgz", good)},
		{Package: "p", Version: "x", Files: file("p/-/p-x.tgz", good)},
		{Package: "p", Version: "1.6.0"},
	}}
	got := shownVersions(md, "p", map[string]bool{"1.3.0": true})
	if k := keys(got); !slices.Equal(k, []string{"1.0.0"}) {
		t.Fatalf("shown = %v", k)
	}
}

func TestRenderRawOrder(t *testing.T) {
	// "time" and "dist-tags" before "versions", as some registries write them.
	_, i1 := sum("p1.0.0")
	doc := `{"time":{"1.0.0":"` + tOld + `","9.0.0":"` + tOld + `"},"dist-tags":{"latest":"1.0.0"},"name":"p",` +
		`"versions":{"1.0.0":{"name":"p","version":"1.0.0","dist":{"tarball":"https://r.example/p.tgz",` +
		`"integrity":"` + i1 + `"}}}}`
	out, err := renderDoc(t, doc, "p", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := keys(decode[map[string]string](t, out["time"])); !slices.Equal(got, []string{"1.0.0"}) {
		t.Errorf("time = %v", got)
	}
	if !strings.Contains(string(out["versions"]), "mirror.example") {
		t.Errorf("versions = %s", out["versions"])
	}
}

func withRaw(md ecosystem.Metadata, raw string) ecosystem.Metadata {
	md.Raw = []byte(raw)
	return md
}

func TestTypeAndRewrites(t *testing.T) {
	a := New()
	if a.Type() != "npm" || !a.Rewrites() {
		t.Fatal("Type or Rewrites is wrong")
	}
}
