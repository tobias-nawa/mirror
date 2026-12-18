// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func at(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return tm.UTC()
}

// The version list gets every version with its publish time. An unlisted version has none: nuget.org writes the
// year 1900 into it.
func TestMetadataVersions(t *testing.T) {
	a := newAdapter(t)
	for _, path := range []string{"flat/newtonsoft.json/index.json", "registration/newtonsoft.json/index.json"} {
		f := newtonsoft(t)
		md, err := a.Metadata(t.Context(), f, parse(t, a, path))
		if err != nil {
			t.Fatal(err)
		}
		want := []ecosystem.Version{
			{Package: "newtonsoft.json", Version: "12.0.1", Published: at(t, vOld.published)},
			{Package: "newtonsoft.json", Version: "13.0.2"},
			{Package: "newtonsoft.json", Version: "13.0.3", Published: at(t, vCurrent.published)},
			{Package: "newtonsoft.json", Version: "14.0.1-beta2", Published: at(t, vBeta.published)},
		}
		if fmt.Sprint(md.Versions) != fmt.Sprint(want) {
			t.Errorf("%s: versions = %v, want %v", path, md.Versions, want)
		}
		if strings.Join(f.calls, " ") != "index.json "+upHive+"newtonsoft.json/index.json" {
			t.Errorf("%s: asked %v", path, f.calls)
		}
		for _, accept := range f.accepts {
			if accept != "application/json" {
				t.Errorf("Accept %q", accept)
			}
		}
	}
}

// The publish time is zero when the entry has none mirror can use.
func TestMetadataPublishTimes(t *testing.T) {
	tests := []struct {
		name  string
		extra map[string]any
		want  string
	}{
		{"listed absent", map[string]any{"listed": nil}, "2023-03-08T07:42:54.647Z"},
		{"offset", map[string]any{"published": "2023-03-08T09:42:54+02:00"}, "2023-03-08T07:42:54Z"},
		{"listed false", map[string]any{"listed": false}, ""},
		{"listed not a boolean", map[string]any{"listed": "true"}, ""},
		{"year 1900 while listed", map[string]any{"published": "1900-01-01T00:00:00+00:00"}, ""},
		{"published absent", map[string]any{"published": nil}, ""},
		{"not RFC 3339", map[string]any{"published": "03/08/2023 07:42:54"}, ""},
		{"no zone", map[string]any{"published": "2023-03-08T07:42:54"}, ""},
		{"a number", map[string]any{"published": 1678261374}, ""},
	}
	a := newAdapter(t)
	for _, tt := range tests {
		f := newFakeFetcher()
		f.docs["index.json"] = serviceDoc("RegistrationsBaseUrl/3.6.0", upHive)
		v := vCurrent
		v.extra = tt.extra
		f.docs[upHive+"newtonsoft.json/index.json"] = indexDoc(t, inlinePage("Newtonsoft.Json", v))
		md, err := a.Metadata(t.Context(), f, parse(t, a, "flat/newtonsoft.json/index.json"))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		want := time.Time{}
		if tt.want != "" {
			want = at(t, tt.want)
		}
		if got := md.Versions[0].Published; !got.Equal(want) {
			t.Errorf("%s: published %v, want %v", tt.name, got, want)
		}
	}
}

// pagedNewtonsoft is an upstream whose index holds two pages by reference and one inline.
func pagedNewtonsoft(t testing.TB) *fakeFetcher {
	f := newtonsoft(t)
	id := "Newtonsoft.Json"
	f.docs[upHive+"newtonsoft.json/index.json"] = indexDoc(t, refPage(id, "12.0.1", "13.0.2", 2),
		refPage(id, "13.0.3", "13.0.3", 1), inlinePage(id, vBeta))
	p1 := inlinePage(id, vOld, vUnlisted)
	p1["@id"] = pageURL(id, "12.0.1", "13.0.2")
	f.docs[pageURL(id, "12.0.1", "13.0.2")] = marshal(t, p1)
	p2 := inlinePage(id, vCurrent)
	p2["@id"] = pageURL(id, "13.0.3", "13.0.3")
	f.docs[pageURL(id, "13.0.3", "13.0.3")] = marshal(t, p2)
	return f
}

func TestMetadataPagedIndex(t *testing.T) {
	a := newAdapter(t)
	f := pagedNewtonsoft(t)
	req := parse(t, a, "registration/newtonsoft.json/index.json")
	md, err := a.Metadata(t.Context(), f, req)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, v := range md.Versions {
		got = append(got, v.Version)
	}
	if strings.Join(got, " ") != "12.0.1 13.0.2 13.0.3 14.0.1-beta2" {
		t.Errorf("versions %v", got)
	}
	// Raw is an index with every page inline, which Render reads.
	pages, err := a.parseIndex(md.Raw)
	if err != nil || len(pages) != 3 {
		t.Fatalf("Raw has %d pages, %v", len(pages), err)
	}
	for _, p := range pages {
		if p.leaves == nil {
			t.Errorf("page %s of Raw is not inline", p.url)
		}
	}
}

// A .nupkg request reads the page that holds the version, then its catalog leaf for the hash.
func TestMetadataPackage(t *testing.T) {
	a := newAdapter(t)
	f := pagedNewtonsoft(t)
	req := parse(t, a, "flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg")
	md, err := a.Metadata(t.Context(), f, req)
	if err != nil {
		t.Fatal(err)
	}
	_, _, sum := nupkg("Newtonsoft.Json", "13.0.3")
	want := ecosystem.Version{Package: "newtonsoft.json", Version: "13.0.3", Published: at(t, vCurrent.published),
		Files: []ecosystem.File{{
			Path:   req.Path,
			Source: contentURL("Newtonsoft.Json", "13.0.3"),
			Hashes: []ecosystem.Hash{{Algorithm: HashSHA512, Value: sum}},
		}}}
	if len(md.Versions) != 1 || fmt.Sprint(md.Versions[0]) != fmt.Sprint(want) {
		t.Fatalf("versions = %+v, want %+v", md.Versions, want)
	}
	if f.asked(pageURL("Newtonsoft.Json", "12.0.1", "13.0.2")) {
		t.Error("the adapter read a page whose bounds do not hold the version")
	}
	if !f.asked(catalogURL("Newtonsoft.Json", "13.0.3")) {
		t.Error("the adapter did not read the catalog leaf")
	}
}

// The catalog leaf gives the hash. A leaf mirror cannot use gives none, and the core blocks the file with
// hash-missing; a leaf of another version is an error.
func TestMetadataPackageHash(t *testing.T) {
	_, b64, sum := nupkg("Newtonsoft.Json", "13.0.3")
	tests := []struct {
		name      string
		extra     map[string]any
		missing   bool
		wantHash  string
		published string
		code      string
	}{
		{"SHA512", nil, false, sum, vCurrent.published, ""},
		{"algorithm in lower case", map[string]any{"packageHashAlgorithm": "sha512"}, false, sum, vCurrent.published, ""},
		{"SHA256", map[string]any{"packageHashAlgorithm": "SHA256"}, false, "", vCurrent.published, ""},
		{"no algorithm", map[string]any{"packageHashAlgorithm": nil}, false, "", vCurrent.published, ""},
		{"no hash", map[string]any{"packageHash": nil}, false, "", vCurrent.published, ""},
		{"hex hash", map[string]any{"packageHash": sum}, false, "", vCurrent.published, ""},
		{"URL-safe base64", map[string]any{"packageHash": "-" + b64[1:]}, false, "", vCurrent.published, ""},
		{"short hash", map[string]any{"packageHash": b64[:84] + "===="}, false, "", vCurrent.published, ""},
		{"later in the catalog", map[string]any{"published": "2026-12-01T00:00:00Z"}, false, sum,
			"2026-12-01T00:00:00Z", ""},
		{"earlier in the catalog", map[string]any{"published": "2001-01-01T00:00:00Z"}, false, sum,
			vCurrent.published, ""},
		{"unlisted in the catalog", map[string]any{"listed": false}, false, sum, "", ""},
		{"no catalog leaf", nil, true, "", vCurrent.published, ""},
		{"another version", map[string]any{"version": "13.0.2"}, false, "", "", ecosystem.CodeUpstreamUnavailable},
		{"another package", map[string]any{"id": "Other"}, false, "", "", ecosystem.CodeUpstreamUnavailable},
		{"a deleted package", map[string]any{"@type": "PackageDelete"}, false, "", "",
			ecosystem.CodeUpstreamUnavailable},
		{"no type", map[string]any{"@type": nil}, false, "", "", ecosystem.CodeUpstreamUnavailable},
	}
	a := newAdapter(t)
	req := parse(t, a, "flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg")
	for _, tt := range tests {
		f := newtonsoft(t)
		f.docs[catalogURL("Newtonsoft.Json", "13.0.3")] = catalogDoc(t, "Newtonsoft.Json", "13.0.3",
			vCurrent.published, tt.extra)
		if tt.missing {
			delete(f.docs, catalogURL("Newtonsoft.Json", "13.0.3"))
		}
		md, err := a.Metadata(t.Context(), f, req)
		if tt.code != "" {
			wantCode(t, err, tt.code)
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		file := md.Versions[0].Files[0]
		gotHash := ""
		if len(file.Hashes) == 1 {
			gotHash = file.Hashes[0].Value
		}
		if gotHash != tt.wantHash {
			t.Errorf("%s: hash %q, want %q", tt.name, gotHash, tt.wantHash)
		}
		want := time.Time{}
		if tt.published != "" {
			want = at(t, tt.published)
		}
		if got := md.Versions[0].Published; !got.Equal(want) {
			t.Errorf("%s: published %v, want %v", tt.name, got, want)
		}
	}
}

// A leaf without a usable catalog URL gives a file without a hash, and no catalog request.
func TestMetadataPackageWithoutCatalogURL(t *testing.T) {
	a := newAdapter(t)
	f := newFakeFetcher()
	f.docs["index.json"] = serviceDoc("RegistrationsBaseUrl/3.6.0", upHive)
	v := vCurrent
	v.extra = map[string]any{"@id": "urn:catalog"}
	f.docs[upHive+"newtonsoft.json/index.json"] = indexDoc(t, inlinePage("Newtonsoft.Json", v))
	md, err := a.Metadata(t.Context(), f, parse(t, a, "flat/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"))
	if err != nil {
		t.Fatal(err)
	}
	if len(md.Versions[0].Files[0].Hashes) != 0 || len(f.calls) != 2 {
		t.Errorf("file %+v, calls %v", md.Versions[0].Files[0], f.calls)
	}
}

func TestMetadataService(t *testing.T) {
	a := newAdapter(t)
	f := newFakeFetcher()
	md, err := a.Metadata(t.Context(), f, parse(t, a, "index.json"))
	if err != nil || md.Raw != nil || md.Versions != nil || len(f.calls) != 0 {
		t.Errorf("Metadata = %+v, %v, calls %v", md, err, f.calls)
	}
}
