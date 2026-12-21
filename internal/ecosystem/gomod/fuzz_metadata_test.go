// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// docFetcher is an upstream that answers every list with list, every .info with info, and @latest with latest.
type docFetcher struct{ list, info, latest []byte }

func (f docFetcher) Get(_ context.Context, source, _ string) (io.ReadCloser, error) {
	var doc []byte
	switch {
	case strings.HasSuffix(source, "/@v/list"):
		doc = f.list
	case strings.HasSuffix(source, ".info"):
		doc = f.info
	case strings.HasSuffix(source, "/@latest"):
		doc = f.latest
	default:
		return nil, fmt.Errorf("fuzz upstream: 404 for %s: %w", source, ecosystem.ErrNotFound)
	}
	return io.NopCloser(bytes.NewReader(doc)), nil
}

// fuzzModule is the module the fuzz requests name.
const fuzzModule = "example.com/m"

// FuzzMetadata feeds the documents of an upstream proxy and a checksum database record through Metadata and Render,
// as the core does. Whatever the documents hold, the metadata names only canonical versions of the module with a
// time in UTC or none, a rendered list or @latest names only those versions, and a file hash is a base64 SHA-256.
func FuzzMetadata(f *testing.F) {
	f.Add([]byte("v1.0.0\nv1.1.0\n"), []byte(infoDoc("v1.0.0", "2026-12-15T17:53:12Z")),
		[]byte(`{"Version":"v1.1.0","Time":"2026-12-15T17:53:12Z"}`),
		[]byte(fuzzModule+" v1.0.0 h1:"+zipH1+"\n"+fuzzModule+" v1.0.0/go.mod h1:"+modH1+"\n"))
	f.Add([]byte(""), []byte(`{"Version":"v1.0.0"}`),
		[]byte(`{"Version":"v0.0.0-20191109021931-daa7c04131f5","Time":"2019-11-09T02:19:31Z"}`), []byte(""))
	f.Add([]byte("v2.0.0\nv1.0.0-rc.1 x\n\x00\n"), []byte(`{"Version":"v1.0.0","Time":"2026-12-15T17:53:12+02:00"}`),
		[]byte(`null`), []byte(fuzzModule+" v1.0.0 h1:x\n"))
	a := New(Options{})
	f.Fuzz(func(t *testing.T, list, info, latest, record []byte) {
		up := docFetcher{list: list, info: info, latest: latest}
		for _, path := range []string{fuzzModule + "/@v/list", fuzzModule + "/@latest",
			fuzzModule + "/@v/v1.0.0.info"} {
			checkFuzzMetadata(t, a, up, path)
		}
		sums := New(Options{Sums: fakeSums{records: map[string]string{fuzzModule + "@v1.0.0": string(record)}}})
		req, err := sums.Parse("GET", fuzzModule+"/@v/v1.0.0.zip", "")
		if err != nil {
			t.Fatal(err)
		}
		md, err := sums.Metadata(t.Context(), up, req)
		if err != nil {
			return
		}
		for _, file := range md.Versions[0].Files {
			for _, h := range file.Hashes {
				if !validH1(h.Value) {
					t.Fatalf("file %s has the hash %q", file.Path, h.Value)
				}
			}
		}
	})
}

// checkFuzzMetadata reads the metadata of path from up, renders it, and checks both.
func checkFuzzMetadata(t *testing.T, a *Adapter, up ecosystem.Fetcher, path string) {
	req, err := a.Parse("GET", path, "")
	if err != nil {
		t.Fatal(err)
	}
	md, err := a.Metadata(t.Context(), up, req)
	if err != nil {
		return
	}
	known := fuzzVersions(t, path, md)
	var b bytes.Buffer
	if err := a.Render(&b, req, md, nil, ""); err != nil {
		return
	}
	switch {
	case strings.HasSuffix(path, "/@v/list"):
		for _, line := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
			if line != "" && !known[line] {
				t.Fatalf("%s: rendered the line %q", path, line)
			}
		}
	case strings.HasSuffix(path, "/@latest"):
		var doc latestInfo
		if err := json.Unmarshal(b.Bytes(), &doc); err != nil || !known[doc.Version] {
			t.Fatalf("%s: rendered %q: %v", path, b.String(), err)
		}
	default:
		if !known["v1.0.0"] || len(md.Versions) != 1 {
			t.Fatalf("%s: metadata of another version: %+v", path, md.Versions)
		}
	}
}

// fuzzVersions checks every version of md and returns the set of them.
func fuzzVersions(t *testing.T, path string, md ecosystem.Metadata) map[string]bool {
	known := map[string]bool{}
	for _, v := range md.Versions {
		if _, ok := parseVersion(v.Version); !ok || v.Package != fuzzModule {
			t.Fatalf("%s: metadata names %q of %q", path, v.Version, v.Package)
		}
		if !v.Published.IsZero() && v.Published.Location().String() != "UTC" {
			t.Fatalf("%s: time %v is not in UTC", path, v.Published)
		}
		known[v.Version] = true
	}
	return known
}

// FuzzParseVersion checks the version parser that every upstream version passes: an accepted version has no space,
// compares equal to itself, and orders the same way from both sides.
func FuzzParseVersion(f *testing.F) {
	for _, s := range []string{"v1.0.0", "v1.0.0-rc.1", "v2.0.0+incompatible", "v0.0.0-20191109021931-daa7c04131f5",
		"v1.2.4-0.20191109021931-daa7c04131f5", "v1.0.0-01", "v01.0.0", "1.0.0", "v1.0", "v1.0.0+build"} {
		f.Add(s, "v1.0.0")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		va, ok := parseVersion(a)
		if !ok {
			return
		}
		if strings.ContainsAny(a, " \t\r\n\x00") || !strings.HasPrefix(a, "v") {
			t.Fatalf("accepted %q", a)
		}
		if compareVersions(va, va) != 0 {
			t.Fatalf("%q differs from itself", a)
		}
		if _, ok := pseudoTime(a); ok && !isPseudo(a) {
			t.Fatalf("%q has a pseudo-version time and is no pseudo-version", a)
		}
		vb, ok := parseVersion(b)
		if !ok {
			return
		}
		if compareVersions(va, vb) != -compareVersions(vb, va) {
			t.Fatalf("%q and %q compare differently from each side", a, b)
		}
	})
}
