// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func metadata(t *testing.T, a *Adapter, f ecosystem.Fetcher, path string) (ecosystem.Metadata, error) {
	t.Helper()
	req, err := a.Parse("GET", path, pipAccept)
	if err != nil {
		t.Fatalf("Parse(%q): %v", path, err)
	}
	return a.Metadata(t.Context(), f, req)
}

func versionsEqual(a, b []ecosystem.Version) bool {
	return slices.EqualFunc(a, b, func(x, y ecosystem.Version) bool {
		return x.Package == y.Package && x.Version == y.Version && x.Published.Equal(y.Published) &&
			slices.EqualFunc(x.Files, y.Files, func(p, q ecosystem.File) bool {
				return p.Path == q.Path && p.Source == q.Source && slices.Equal(p.Hashes, q.Hashes) &&
					p.Published.Equal(q.Published)
			})
	})
}

var (
	oldTime   = time.Date(2011, 2, 14, 8, 49, 42, 641660000, time.UTC)
	whlTime   = time.Date(2026, 5, 14, 19, 25, 26, 443000000, time.UTC)
	sdistTime = time.Date(2026, 5, 14, 19, 25, 27, 735762000, time.UTC)
)

// requestsVersions are the versions of requestsPage.
func requestsVersions() []ecosystem.Version {
	sha := func(v string) []ecosystem.Hash { return []ecosystem.Hash{{Algorithm: HashSHA256, Value: v}} }
	return []ecosystem.Version{
		{Package: "requests", Version: "0.2.0", Published: oldTime, Files: []ecosystem.File{
			{Path: "files/requests/requests-0.2.0.tar.gz", Source: filesURL + "requests-0.2.0.tar.gz",
				Hashes: sha(oldSum), Published: oldTime},
		}},
		{Package: "requests", Version: "2.34.2", Published: sdistTime, Files: []ecosystem.File{
			{Path: "files/requests/requests-2.34.2-py3-none-any.whl",
				Source: filesURL + "requests-2.34.2-py3-none-any.whl", Hashes: sha(whlHash), Published: whlTime},
			{Path: "files/requests/requests-2.34.2-py3-none-any.whl.metadata",
				Source: filesURL + "requests-2.34.2-py3-none-any.whl.metadata", Hashes: sha(metaHash),
				Published: whlTime},
			{Path: "files/requests/requests-2.34.2.tar.gz", Source: filesURL + "requests-2.34.2.tar.gz",
				Hashes: sha(sdistSum), Published: sdistTime},
		}},
	}
}

func TestMetadataProject(t *testing.T) {
	f := newFakeFetcher()
	f.docs["simple/requests/"] = requestsPage(t)
	md, err := metadata(t, newAdapter(t), f, "simple/requests/")
	if err != nil {
		t.Fatal(err)
	}
	if string(md.Raw) != f.docs["simple/requests/"] {
		t.Error("Raw is not the upstream page")
	}
	if !versionsEqual(md.Versions, requestsVersions()) {
		t.Fatalf("Versions =\n%+v\nwant\n%+v", md.Versions, requestsVersions())
	}
	if !slices.Equal(f.accepts, []string{MediaJSON}) {
		t.Errorf("asked with Accept %q, want the JSON form only", f.accepts)
	}
}

func TestMetadataFile(t *testing.T) {
	f := newFakeFetcher()
	f.docs["simple/requests/"] = requestsPage(t)
	a := newAdapter(t)
	for _, path := range []string{
		"files/requests/requests-2.34.2.tar.gz",
		"files/requests/requests-2.34.2-py3-none-any.whl",
		"files/requests/requests-2.34.2-py3-none-any.whl.metadata",
	} {
		md, err := metadata(t, a, f, path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if !versionsEqual(md.Versions, requestsVersions()[1:]) {
			t.Fatalf("%s: Versions =\n%+v", path, md.Versions)
		}
	}
	for _, path := range []string{
		"files/requests/requests-0.2.0.tar.gz.metadata", // no core metadata upstream
		"files/requests/requests-9.0.tar.gz",
	} {
		_, err := metadata(t, a, f, path)
		wantCode(t, err, ecosystem.CodeNotFound)
	}
}

// TestPublishedPerFile checks that a version is as old as its newest file and has no time when one file has none,
// while each file keeps its own time.
func TestPublishedPerFile(t *testing.T) {
	f := newFakeFetcher()
	f.docs["simple/foo/"] = pageDoc(t, "foo",
		fileEntry("foo-1.0.tar.gz", oldSum, "2026-01-02T00:00:00Z"),
		fileEntry("foo-1.0-py3-none-any.whl", whlHash, "2026-12-17T00:00:00Z"),
		fileEntry("foo-2.0.tar.gz", oldSum, "2026-01-02T00:00:00Z"),
		fileEntry("foo-2.0-py3-none-any.whl", whlHash, "<absent>").with("upload-time", "<absent>").
			with("hashes", map[string]any{}),
	)
	md, err := metadata(t, newAdapter(t), f, "simple/foo/")
	if err != nil {
		t.Fatal(err)
	}
	day := func(m time.Month, d int) time.Time { return time.Date(2026, m, d, 0, 0, 0, 0, time.UTC) }
	if len(md.Versions) != 2 || !md.Versions[0].Published.Equal(day(12, 17)) || !md.Versions[1].Published.IsZero() {
		t.Fatalf("Versions = %+v", md.Versions)
	}
	files := md.Versions[1].Files
	if !files[0].Published.Equal(day(1, 2)) || !files[1].Published.IsZero() || files[1].Hashes != nil {
		t.Fatalf("files of 2.0 = %+v", files)
	}
}

// TestSpellingsOfOneVersion lists one version in two spellings and a local variant of it. The adapter groups the
// files by the key of their version and reports the normal form of the first file of each group, so the core decides
// "1.0" and "1.0.0" once, and hiding that version hides both files. A request for the 1.0.0 wheel gets the group.
func TestSpellingsOfOneVersion(t *testing.T) {
	page := pageDoc(t, "foo",
		fileEntry("foo-1.0.tar.gz", oldSum, "2026-12-17T00:00:00Z"),
		fileEntry("foo-1.0.0-py3-none-any.whl", whlHash, "2026-12-17T00:00:00Z"),
		fileEntry("foo-1.0+local-py3-none-any.whl", whlHash, "2026-12-17T00:00:00Z"),
	)
	f := newFakeFetcher()
	f.docs["simple/foo/"] = page
	a := newAdapter(t)
	md, err := metadata(t, a, f, "simple/foo/")
	if err != nil {
		t.Fatal(err)
	}
	if len(md.Versions) != 2 || md.Versions[0].Version != "1.0" || len(md.Versions[0].Files) != 2 ||
		md.Versions[1].Version != "1.0+local" {
		t.Fatalf("Versions = %+v, want 1.0 with two files and 1.0+local", md.Versions)
	}
	got, err := render(t, a, "simple/foo/", pipAccept, md, map[string]bool{"1.0": true})
	if err != nil || strings.Contains(got, "foo-1.0.0-") || strings.Contains(got, "foo-1.0.tar.gz") ||
		!strings.Contains(got, `"versions":["1.0+local"]`) {
		t.Fatalf("Render with 1.0 hidden = %s, %v, want only the local version", got, err)
	}
	got, err = render(t, a, "simple/foo/", pipAccept, md, nil)
	if err != nil || !strings.Contains(got, `"versions":["1.0","1.0+local"]`) {
		t.Fatalf("Render = %s, %v, want the versions 1.0 and 1.0+local", got, err)
	}
	checkFileVersion(t, a, f, "files/foo/foo-1.0.0-py3-none-any.whl", "1.0")
}

// checkFileVersion fails unless the metadata of a file request is the one version named want.
func checkFileVersion(t *testing.T, a *Adapter, f *fakeFetcher, path, want string) {
	t.Helper()
	md, err := metadata(t, a, f, path)
	if err != nil || len(md.Versions) != 1 || md.Versions[0].Version != want {
		t.Fatalf("Metadata(%s) = %+v, %v, want the version %s", path, md.Versions, err, want)
	}
}

func TestMetadataRoot(t *testing.T) {
	f := newFakeFetcher()
	md, err := metadata(t, newAdapter(t), f, "simple/")
	if err != nil || md.Raw != nil || md.Versions != nil || len(f.calls) != 0 {
		t.Fatalf("Metadata(simple/) = %+v, %v after %d upstream requests", md, err, len(f.calls))
	}
}

func TestMetadataErrors(t *testing.T) {
	tests := []struct {
		name    string
		doc     string
		err     error
		code    string
		wantErr error
	}{
		{name: "not found", code: ecosystem.CodeNotFound},
		{name: "broken", err: errBroken, wantErr: errBroken},
		{name: "too large", doc: strings.Repeat(" ", maxPageBytes+1), code: ecosystem.CodeSizeLimit},
		{name: "invalid", doc: "<html></html>", code: ecosystem.CodeUpstreamUnavailable},
		{name: "too many files", doc: `{"meta":{"api-version":"1.1"},"name":"foo","files":[` +
			strings.Repeat("{},", maxFiles) + "{}]}", code: ecosystem.CodeSizeLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeFetcher()
			if tt.doc != "" {
				f.docs["simple/foo/"] = tt.doc
			}
			if tt.err != nil {
				f.errs["simple/foo/"] = tt.err
			}
			for _, path := range []string{"simple/foo/", "files/foo/foo-1.0.tar.gz"} {
				_, err := metadata(t, newAdapter(t), f, path)
				if tt.wantErr != nil {
					if !errors.Is(err, tt.wantErr) {
						t.Fatalf("%s: error = %v, want %v", path, err, tt.wantErr)
					}
					continue
				}
				wantCode(t, err, tt.code)
			}
		})
	}
}

func TestMetadataRequestMismatch(t *testing.T) {
	a := newAdapter(t)
	req := ecosystem.Request{Kind: ecosystem.KindMetadata, Package: "flask", Path: "simple/requests/"}
	if _, err := a.Metadata(t.Context(), newFakeFetcher(), req); err == nil {
		t.Fatal("Metadata accepted a request whose package differs from its path")
	}
}
