// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// render runs Metadata and Render for path, with the versions in hidden hidden.
func render(t *testing.T, f *fakeFetcher, path string, hidden ...string) ([]byte, error) {
	t.Helper()
	a := newAdapter(t)
	req := parse(t, a, path)
	md, err := a.Metadata(t.Context(), f, req)
	if err != nil {
		t.Fatal(err)
	}
	h := make(map[string]bool)
	for _, v := range hidden {
		h[v] = true
	}
	var b bytes.Buffer
	err = a.Render(&b, req, md, h, mirrorURL)
	return b.Bytes(), err
}

func TestRenderVersions(t *testing.T) {
	f := newtonsoft(t)
	out, err := render(t, f, "flat/newtonsoft.json/index.json", "14.0.1-beta2", "13.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"versions":["12.0.1","13.0.3"]}` {
		t.Errorf("version list %s", out)
	}
	_, err = render(t, f, "flat/newtonsoft.json/index.json", "12.0.1", "13.0.2", "13.0.3", "14.0.1-beta2")
	if !errors.Is(err, ecosystem.ErrHidden) {
		t.Errorf("Render with every version hidden = %v, want ErrHidden", err)
	}
}

// The versions are written in ascending order of precedence, whatever order the upstream uses.
func TestRenderVersionsSorted(t *testing.T) {
	f := newtonsoft(t)
	f.docs[upHive+"newtonsoft.json/index.json"] = indexDoc(t, inlinePage("Newtonsoft.Json", vBeta, vCurrent,
		ver{v: "13.0.3-rc.10", published: vOld.published}, ver{v: "13.0.3-rc.9", published: vOld.published},
		ver{v: "1.0.0.1", published: vOld.published}))
	out, err := render(t, f, "flat/newtonsoft.json/index.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"versions":["1.0.0.1","13.0.3-rc.9","13.0.3-rc.10","13.0.3","14.0.1-beta2"]}` {
		t.Errorf("version list %s", out)
	}
}

func TestRenderRegistration(t *testing.T) {
	f := newtonsoft(t)
	out, err := render(t, f, "registration/newtonsoft.json/index.json", "14.0.1-beta2")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("api.example")) || bytes.Contains(out, []byte("nuget.example")) {
		t.Errorf("the registration names the upstream: %s", out)
	}
	var doc regIndex
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	self := mirrorURL + "/registration/newtonsoft.json/index.json"
	if doc.ID != self || doc.Count != 1 || len(doc.Items) != 1 {
		t.Fatalf("index %s", out)
	}
	p := doc.Items[0]
	if p.Count != 3 || p.Lower != "12.0.1" || p.Upper != "13.0.3" || p.Parent != self ||
		p.ID != self+"#page/12.0.1/13.0.3" || len(p.Items) != 3 {
		t.Fatalf("page %+v", p)
	}
	checkCurrentLeaf(t, p.Items[2], self)
	if unlisted := p.Items[1].CatalogEntry; string(unlisted["listed"]) != "false" {
		t.Errorf("the unlisted version has listed %s", unlisted["listed"])
	}
}

// checkCurrentLeaf checks the rendered leaf of vCurrent on the registration index self.
func checkCurrentLeaf(t *testing.T, l regLeaf, self string) {
	t.Helper()
	content := mirrorURL + "/flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"
	if l.ID != self+"#version/13.0.3" || l.PackageContent != content || l.Registration != self {
		t.Errorf("leaf %+v", l)
	}
	e := l.CatalogEntry
	want := map[string]string{
		"@id": `"` + l.ID + `"`, "id": `"Newtonsoft.Json"`, "version": `"13.0.3"`, "listed": "true",
		"packageContent": `"` + content + `"`, "published": `"` + vCurrent.published + `"`, "tags": `["json"]`,
		"language": `""`, "authors": `"James Newton-King"`,
		"dependencyGroups": `[{"targetFramework":".NETStandard2.0","dependencies":[{"id":"System.Memory",` +
			`"range":"[4.5.5, )"}]}]`,
	}
	for k, v := range want {
		if string(e[k]) != v {
			t.Errorf("catalogEntry.%s = %s, want %s", k, e[k], v)
		}
	}
	for _, k := range []string{"iconUrl", "licenseUrl", "@type"} {
		if _, ok := e[k]; ok {
			t.Errorf("catalogEntry has %s", k)
		}
	}
}

// The members mirror rebuilds keep their documented fields and are left out when they have another type.
func TestRenderCatalogEntry(t *testing.T) {
	tests := []struct {
		name  string
		extra map[string]any
		key   string
		want  string
	}{
		{"deprecation", map[string]any{"deprecation": map[string]any{"reasons": []string{"Legacy"}, "message": "m",
			"alternatePackage": map[string]any{"id": "New", "range": "*"}, "@id": "https://x.example"}},
			"deprecation", `{"reasons":["Legacy"],"message":"m","alternatePackage":{"id":"New","range":"*"}}`},
		{"vulnerabilities", map[string]any{"vulnerabilities": []any{map[string]any{
			"advisoryUrl": "https://github.com/advisories/GHSA-5crp-9r3c-p9vr", "severity": "2", "@type": "x"}}},
			"vulnerabilities", `[{"advisoryUrl":"https://github.com/advisories/GHSA-5crp-9r3c-p9vr","severity":"2"}]`},
		{"advisory URLs that are not usable", map[string]any{"vulnerabilities": []any{
			map[string]any{"advisoryUrl": "javascript:alert(1)", "severity": "3"},
			map[string]any{"advisoryUrl": "https://u:p" + "@x.example/a", "severity": "1"}}},
			"vulnerabilities", `[{"severity":"3"},{"severity":"1"}]`},
		{"advisory URL of another type", map[string]any{"vulnerabilities": []any{
			map[string]any{"advisoryUrl": 7, "severity": "1"}}}, "vulnerabilities", ""},
		{"dependencies of another type", map[string]any{"dependencyGroups": "none"}, "dependencyGroups", ""},
		{"null deprecation", map[string]any{"deprecation": nil}, "deprecation", ""},
		{"authors as a list", map[string]any{"authors": []string{"a", "b"}}, "authors", `["a","b"]`},
		{"authors as a number", map[string]any{"authors": 7}, "authors", ""},
		{"description as an object", map[string]any{"description": map[string]any{}}, "description", ""},
		{"requireLicenseAcceptance", map[string]any{"requireLicenseAcceptance": true}, "requireLicenseAcceptance",
			"true"},
		{"requireLicenseAcceptance as text", map[string]any{"requireLicenseAcceptance": "yes"},
			"requireLicenseAcceptance", ""},
		{"published missing", map[string]any{"published": nil}, "published", ""},
		{"listed as text", map[string]any{"listed": "true"}, "listed", "false"},
	}
	for _, tt := range tests {
		f := newFakeFetcher()
		f.docs["index.json"] = serviceDoc("RegistrationsBaseUrl/3.6.0", upHive)
		v := vCurrent
		v.extra = tt.extra
		f.docs[upHive+"newtonsoft.json/index.json"] = indexDoc(t, inlinePage("Newtonsoft.Json", v))
		out, err := render(t, f, "registration/newtonsoft.json/index.json")
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		var doc regIndex
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		if got := string(doc.Items[0].Items[0].CatalogEntry[tt.key]); got != tt.want {
			t.Errorf("%s: %s = %s, want %s", tt.name, tt.key, got, tt.want)
		}
	}
}

// 130 versions make three pages of at most 64, each with its own count and bounds.
func TestRenderRegistrationPages(t *testing.T) {
	var vs []ver
	for i := range 130 {
		vs = append(vs, ver{v: "1.0." + strconv.Itoa(i), published: vOld.published})
	}
	f := newFakeFetcher()
	f.docs["index.json"] = serviceDoc("RegistrationsBaseUrl/3.6.0", upHive)
	f.docs[upHive+"newtonsoft.json/index.json"] = indexDoc(t, inlinePage("Newtonsoft.Json", vs[64:]...),
		inlinePage("Newtonsoft.Json", vs[:64]...))
	out, err := render(t, f, "registration/newtonsoft.json/index.json", "1.0.0", "1.0.129")
	if err != nil {
		t.Fatal(err)
	}
	var doc regIndex
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	want := []struct {
		count        int
		lower, upper string
	}{{64, "1.0.1", "1.0.64"}, {64, "1.0.65", "1.0.128"}}
	if doc.Count != len(want) || len(doc.Items) != len(want) {
		t.Fatalf("index has %d pages", len(doc.Items))
	}
	for i, w := range want {
		p := doc.Items[i]
		if p.Count != w.count || len(p.Items) != w.count || p.Lower != w.lower || p.Upper != w.upper {
			t.Errorf("page %d: count %d, %d items, %s to %s", i, p.Count, len(p.Items), p.Lower, p.Upper)
		}
	}
}

// Render lists only the versions that the core decided, and refuses what it cannot write.
func TestRenderRefuses(t *testing.T) {
	a := newAdapter(t)
	f := newtonsoft(t)
	req := parse(t, a, "flat/newtonsoft.json/index.json")
	md, err := a.Metadata(t.Context(), f, req)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	undecided := md
	undecided.Versions = md.Versions[:1]
	if err := a.Render(&b, req, undecided, nil, mirrorURL); err != nil || b.String() != `{"versions":["12.0.1"]}` {
		t.Errorf("Render with one decided version = %s, %v", b.String(), err)
	}
	for _, base := range []string{"", "mirror.example", "ftp://mirror.example", "https://mirror.example/?a=b",
		"https://u:p" + "@mirror.example", "https://mirror.example/#x", "https://mirror.example/a b"} {
		if err := a.Render(&b, req, md, nil, base); err == nil {
			t.Errorf("Render accepted base %q", base)
		}
	}
	file := parse(t, a, "flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg")
	if err := a.Render(&b, file, md, nil, mirrorURL); err == nil {
		t.Error("Render wrote a .nupkg")
	}
	bad := req
	bad.Version = "1.0.0"
	if err := a.Render(&b, bad, md, nil, mirrorURL); err == nil {
		t.Error("Render accepted a request that does not match its path")
	}
	paged := md
	paged.Raw = []byte(indexDoc(t, refPage("Newtonsoft.Json", "1.0.0", "2.0.0", 3)))
	if err := a.Render(&b, req, paged, nil, mirrorURL); err == nil {
		t.Error("Render accepted metadata with a page that is not inline")
	}
	for _, raw := range []string{"", "[]", `{"items":[{"items":7}]}`} {
		broken := md
		broken.Raw = []byte(raw)
		if err := a.Render(&b, req, broken, nil, mirrorURL); err == nil {
			t.Errorf("Render accepted Raw %q", raw)
		}
	}
	if strings.Contains(b.String(), "api.example") {
		t.Errorf("a refused Render wrote %s", b.String())
	}
}

// failWriter fails every write.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errBroken }

func TestRenderWriteError(t *testing.T) {
	a := newAdapter(t)
	if err := a.Render(failWriter{}, parse(t, a, "index.json"), noMetadata(), nil, mirrorURL); !errors.Is(err, errBroken) {
		t.Errorf("Render = %v, want %v", err, errBroken)
	}
}
