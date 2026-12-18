// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// FuzzParse checks that a request Parse accepts names a valid ID and key, round-trips through its path, and holds
// nothing that could leave the folder of the package.
func FuzzParse(f *testing.F) {
	for _, s := range []string{"index.json", "flat/newtonsoft.json/index.json", "registration/a/index.json",
		"flat/a/1.0.0/a.1.0.0.nupkg", "flat/a/1.0.0/a.nuspec", "flat/../index.json", "flat/A/index.json",
		"flat/a/1.0.0-RC/a.1.0.0-RC.nupkg"} {
		f.Add(s)
	}
	a := newAdapter(f)
	f.Fuzz(func(t *testing.T, path string) {
		req, err := a.Parse("GET", path, "")
		if err != nil {
			var ee *ecosystem.Error
			if !errors.As(err, &ee) || ee.Code != ecosystem.CodeNotFound {
				t.Fatalf("Parse(%q) = %v, want a not-found error", path, err)
			}
			return
		}
		tg, err := a.reparse(req)
		if err != nil || tg.path() != path {
			t.Fatalf("Parse(%q) = %+v, whose path is %q (%v)", path, req, tg.path(), err)
		}
		if req.Package != "" && !validID(req.Package) || req.Version != "" && !validKey(req.Version) {
			t.Fatalf("Parse(%q) = %+v", path, req)
		}
		if strings.Contains(path, "..") || strings.Contains(path, "//") || strings.ContainsAny(path, "\\%?#") {
			t.Fatalf("Parse accepted %q", path)
		}
	})
}

// FuzzParseService checks that a registration URL from an upstream service index is an absolute http or https URL
// with "/" at the end and no query.
func FuzzParseService(f *testing.F) {
	f.Add(serviceDoc("RegistrationsBaseUrl/3.6.0", upHive))
	f.Add(`{"version":"3.0.0","resources":[{"@id":"https://a.example/r?x","@type":"RegistrationsBaseUrl"}]}`)
	f.Add(`{"version":"3.0.0","resources":[{"@id":"https://a.example","@type":"RegistrationsBaseUrl"},7,null]}`)
	f.Fuzz(func(t *testing.T, doc string) {
		u, err := parseService([]byte(doc))
		if err != nil {
			return
		}
		if !validURL(u) || !strings.HasSuffix(u, "/") || strings.Contains(u, "?") {
			t.Fatalf("parseService(%q) = %q", doc, u)
		}
	})
}

// FuzzRegistration reads an upstream registration index as Metadata does and renders it as Render does. A version
// that Metadata reports must be a key; the rendered documents must be JSON that names no upstream URL and lists
// only versions that Metadata reported and that are not hidden.
func FuzzRegistration(f *testing.F) {
	f.Add(indexDoc(f, inlinePage("Newtonsoft.Json", vOld, vUnlisted, vCurrent, vBeta)), "13.0.3")
	f.Add(`{"items":[{"items":[{"packageContent":"https://a.example/x.nupkg","catalogEntry":{"id":"newtonsoft.json",`+
		`"version":"1.0","published":"2020-01-01T00:00:00Z","dependencyGroups":[{"dependencies":[{"id":"x"}]}]}}]}]}`,
		"")
	f.Add(`{"items":[{"items":[]}]}`, "")
	f.Add(`{"items":[{"@id":"https://a.example/p.json","lower":"1.0.0","upper":"2.0.0"}]}`, "")
	a := newAdapter(f)
	f.Fuzz(func(t *testing.T, doc, hide string) {
		up := newFakeFetcher()
		up.docs["index.json"] = serviceDoc("RegistrationsBaseUrl/3.6.0", upHive)
		up.docs[upHive+"newtonsoft.json/index.json"] = doc
		for _, path := range []string{"flat/newtonsoft.json/index.json", "registration/newtonsoft.json/index.json"} {
			req := parse(t, a, path)
			md, err := a.Metadata(t.Context(), up, req)
			if err != nil {
				return
			}
			reported := make(map[string]bool)
			for _, v := range md.Versions {
				if v.Package != "newtonsoft.json" || !validKey(v.Version) || v.Files != nil {
					t.Fatalf("Metadata reported %+v", v)
				}
				reported[v.Version] = true
			}
			var b bytes.Buffer
			err = a.Render(&b, req, md, map[string]bool{hide: true}, mirrorURL)
			if errors.Is(err, ecosystem.ErrHidden) {
				continue
			}
			if err != nil {
				t.Fatalf("Render: %v", err)
			}
			checkRendered(t, b.Bytes(), reported, hide)
		}
	})
}

// checkRendered checks a rendered version list or registration index.
func checkRendered(t *testing.T, out []byte, reported map[string]bool, hidden string) {
	t.Helper()
	if !json.Valid(out) || bytes.Contains(out, []byte("a.example")) || bytes.Contains(out, []byte("api.example")) {
		t.Fatalf("Render wrote %s", out)
	}
	var doc struct {
		Versions []string  `json:"versions"`
		Items    []regPage `json:"items"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	listed := append(doc.Versions, pageVersions(t, doc.Items)...)
	for i, v := range listed {
		if !reported[v] || v == hidden || i > 0 && compareKeys(listed[i-1], v) >= 0 {
			t.Fatalf("Render listed %v; reported %v, hidden %q", listed, reported, hidden)
		}
	}
}

// pageVersions returns the keys of the versions on rendered registration pages, and checks the count of each page.
func pageVersions(t *testing.T, pages []regPage) []string {
	t.Helper()
	var keys []string
	for _, p := range pages {
		if p.Count != len(p.Items) || p.Count == 0 || p.Count > pageSize {
			t.Fatalf("page %+v", p)
		}
		for _, l := range p.Items {
			var v string
			if err := json.Unmarshal(l.CatalogEntry["version"], &v); err != nil {
				t.Fatal(err)
			}
			k, _ := testKey(v)
			keys = append(keys, k)
		}
	}
	return keys
}

// FuzzCatalog checks that a hash read from a catalog leaf is a SHA-512 in lower-case hex.
func FuzzCatalog(f *testing.F) {
	f.Add(catalogDoc(f, "Newtonsoft.Json", "13.0.3", vCurrent.published, nil))
	f.Add(catalogDoc(f, "Newtonsoft.Json", "13.0.3", vCurrent.published, map[string]any{"@type": "PackageDetails"}))
	f.Add(`{"id":"newtonsoft.json","version":"13.0.3","@type":"PackageDetails","packageHash":"x"}`)
	a := newAdapter(f)
	f.Fuzz(func(t *testing.T, doc string) {
		facts, err := a.readCatalog([]byte(doc), "newtonsoft.json", "13.0.3")
		if err != nil || facts.hash == "" {
			return
		}
		if len(facts.hash) != 2*sha512Size || strings.Trim(facts.hash, "0123456789abcdef") != "" {
			t.Fatalf("readCatalog(%q) gave the hash %q", doc, facts.hash)
		}
	})
}

// FuzzCompareKeys checks that compareKeys is an order: antisymmetric and consistent with equality of keys.
func FuzzCompareKeys(f *testing.F) {
	f.Add("1.0.0", "1.0.0-rc.1")
	f.Add("1.0.0-a.10", "1.0.0-a.9")
	f.Add("1.0.0.0", "1.0.0")
	f.Fuzz(func(t *testing.T, x, y string) {
		c, d := compareKeys(x, y), compareKeys(y, x)
		if c != -d || c == 0 && validKey(x) && validKey(y) && x != y {
			t.Fatalf("compareKeys(%q, %q) = %d, reversed %d", x, y, c, d)
		}
	})
}

// FuzzRefuse checks that the text of a refusal is one line of printable ASCII within the limit.
func FuzzRefuse(f *testing.F) {
	f.Add("cooldown-active", "blocked\nnext line \x1b[2J")
	a := newAdapter(f)
	f.Fuzz(func(t *testing.T, code, message string) {
		r := a.Refuse(ecosystem.Request{}, code, message)
		bad := strings.ContainsFunc(r.Notice, func(c rune) bool { return c < ' ' || c > '~' })
		if len(r.Notice) > maxMessageBytes || bad {
			t.Fatalf("notice %q", r.Notice)
		}
	})
}
