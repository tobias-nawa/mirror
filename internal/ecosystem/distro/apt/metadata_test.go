// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestMetadataPassesReleaseThrough(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	archive(f)
	for _, tt := range []struct{ path, form string }{{"dists/trixie/InRelease", MediaRelease},
		{"dists/trixie/Release.gpg", MediaSignature}} {
		f.set(tt.path, []byte("bytes of "+tt.path))
		md, err := a.Metadata(ctx, f, ecosystem.Request{Kind: ecosystem.KindMetadata, Path: tt.path, Form: tt.form})
		if err != nil || string(md.Raw) != "bytes of "+tt.path {
			t.Errorf("%s: %q, %v", tt.path, md.Raw, err)
		}
	}
	f.set("dists/trixie/Release.gpg", []byte(strings.Repeat("a", maxSignatureBytes+1)))
	_, err := a.Metadata(ctx, f, ecosystem.Request{Kind: ecosystem.KindMetadata, Path: "dists/trixie/Release.gpg",
		Form: MediaSignature})
	wantCode(t, err, ecosystem.CodeSizeLimit)
	_, err = a.Metadata(ctx, f, ecosystem.Request{Kind: ecosystem.KindMetadata, Path: "../InRelease"})
	wantCode(t, err, ecosystem.CodeNotFound)
	if _, err := a.Metadata(ctx, f, ecosystem.Request{Kind: ecosystem.KindFile, Path: "pool/x.deb"}); err == nil {
		t.Error("a request without mirror and upstream passed")
	}
}

func TestIndexFile(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	archive(f)
	text := packagesText()
	byHash := "dists/trixie/main/binary-amd64/by-hash/SHA256/" + sum(text)
	for _, path := range []string{"dists/trixie/main/binary-amd64/Packages.gz", byHash,
		"dists/trixie/main/binary-amd64/by-hash/SHA512/" + sum512(text)} {
		md, err := a.Metadata(ctx, f, fileReq(IndexPackage, path))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		v, file := one(t, md)
		if v.Package != IndexPackage || v.Version != sum(text) || len(file.Hashes) != 2 ||
			file.Hashes[0] != (ecosystem.Hash{Algorithm: HashSHA256, Value: sum(text)}) || file.Path != path {
			t.Errorf("%s: %+v %+v", path, v, file)
		}
	}
	for _, path := range []string{"dists/trixie/main/binary-amd64/Packages.xz",
		"dists/trixie/main/binary-i386/by-hash/SHA256/" + sum(text),
		"dists/trixie/main/binary-amd64/by-hash/SHA1/" + sum(text),
		"dists/trixie/main/binary-amd64/by-hash/SHA512/" + sum(text),
		"dists/trixie/main/binary-amd64/by-hash/SHA256/" + strings.Repeat("c", 64)} {
		md, err := a.Metadata(ctx, f, fileReq(IndexPackage, path))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if v, file := one(t, md); v.Package != IndexPackage || v.Version != "0" || len(file.Hashes) != 0 {
			t.Errorf("%s: %+v %+v, want it unlisted", path, v, file)
		}
	}
}

// The suite folder is asked first, so a per-component Release file is never fetched for an index of the suite.
func TestIndexFileAsksTheSuiteFirst(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	gz := archive(f)
	f.set("dists/trixie/main/binary-amd64/Release", []byte("Archive: trixie\nComponent: main\n"))
	for range 3 {
		md, err := a.Metadata(ctx, f, fileReq(IndexPackage, gz))
		if err != nil || len(md.Versions[0].Files[0].Hashes) != 2 {
			t.Fatalf("%+v, %v", md, err)
		}
	}
	for path, want := range map[string]int{"dists/trixie/InRelease": 3, "dists/trixie/main/InRelease": 0,
		"dists/trixie/main/binary-amd64/Release": 0, "dists/trixie/main/binary-amd64/InRelease": 0} {
		if n := f.count(path); n != want {
			t.Errorf("%s fetched %d times, want %d", path, n, want)
		}
	}
}

// One request for an index fetches at most indexFetches Release files, and a folder whose Release file the upstream
// does not have is not asked again from its first miss.
func TestIndexFileBoundsFetches(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	text := []byte("Package: a\n")
	f.set("flat/Release", releaseText("", file{"Packages", text}))
	for range 2 {
		if md, err := a.Metadata(ctx, f, fileReq(IndexPackage, "flat/Packages")); err != nil ||
			len(md.Versions[0].Files[0].Hashes) != 2 {
			t.Fatalf("%+v, %v", md, err)
		}
	}
	if n := f.count("flat/InRelease"); n != 1 {
		t.Errorf("a missing InRelease was asked %d times, want 1", n)
	}
	deep := "dists/s/a/b/c/Packages.gz"
	f.set("dists/s/a/b/InRelease", releaseText("", file{"c/Packages.gz", text}))
	before := f.total()
	_, err := a.Metadata(ctx, f, fileReq(IndexPackage, deep))
	wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
	if n := f.total() - before; n != indexFetches {
		t.Errorf("one request fetched %d Release files, want %d", n, indexFetches)
	}
	// The folders that missed are not asked again, so later requests reach the Release file further down.
	var md ecosystem.Metadata
	for range 3 {
		md, _ = a.Metadata(ctx, f, fileReq(IndexPackage, deep))
	}
	if len(md.Versions[0].Files[0].Hashes) != 2 {
		t.Errorf("the Release file further down was not found: %+v", md)
	}
}

func TestIndexFileErrors(t *testing.T) {
	ctx := context.Background()
	gz := "dists/trixie/main/binary-amd64/Packages.gz"
	tests := []struct {
		name  string
		setup func(*fake)
		code  string
	}{
		{"upstream down", func(f *fake) {
			f.fail("dists/trixie/InRelease", ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "x"))
		}, ecosystem.CodeUpstreamUnavailable},
		{"broken Release", func(f *fake) { f.set("dists/trixie/InRelease", []byte("Suite: a\nSuite: b\n")) },
			ecosystem.CodeUpstreamUnavailable},
		{"dated in the future", func(f *fake) {
			f.set("dists/trixie/InRelease", []byte("Date: Mon, 21 Dec 2026 00:00:11 UTC\nSHA256:\n "+sum(nil)+
				" 0 main/binary-amd64/Packages.gz\n"))
		}, ecosystem.CodeUpstreamUnavailable},
		{"expired", func(f *fake) {
			f.set("dists/trixie/InRelease", releaseText("Valid-Until: Sun, 20 Dec 2026 00:00:00 UTC\n",
				file{"main/binary-amd64/Packages.gz", nil}))
		}, ecosystem.CodeUpstreamUnavailable},
	}
	for _, tt := range tests {
		a, f := testAdapter(t), newFake()
		archive(f)
		tt.setup(f)
		_, err := a.Metadata(ctx, f, fileReq(IndexPackage, gz))
		wantCode(t, err, tt.code)
	}
	// A Date up to maxFutureTime ahead is accepted, as apt does.
	a, f := testAdapter(t), newFake()
	f.set("dists/trixie/InRelease", []byte("Date: Mon, 21 Dec 2026 00:00:10 UTC\nSHA256:\n "+sum(nil)+
		" 0 main/binary-amd64/Packages.gz\n"))
	if md, err := a.Metadata(ctx, f, fileReq(IndexPackage, gz)); err != nil ||
		len(md.Versions[0].Files[0].Hashes) != 1 {
		t.Errorf("a Date 10 seconds ahead: %+v, %v", md, err)
	}
	// Three folders may hold the Release file; each request asks indexFetches of the six names.
	a, f = testAdapter(t), newFake()
	for range 2 {
		_, err := a.Metadata(ctx, f, fileReq(IndexPackage, gz))
		wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
	}
	wantUnlisted(t, a, f, fileReq(IndexPackage, gz))
	f.set("dists/trixie/Release", releaseText("", file{"main/binary-amd64/Packages.gz", []byte("x")}))
	md, err := testAdapter(t).Metadata(ctx, f, fileReq(IndexPackage, gz))
	if err != nil || len(md.Versions[0].Files[0].Hashes) != 2 {
		t.Errorf("Release without InRelease: %+v, %v", md, err)
	}
}

// amd64 is the index folder of archive.
const amd64 = "dists/trixie/main/binary-amd64/"

func TestPackageFile(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	c := []byte("deb content")
	path := "pool/main/d/demo/demo_1.0-1_all.deb"
	gz := archive(f, deb{"demo", "1.0-1", path, sum(c)}, deb{"Bad_Name", "1", "pool/bad.deb", sum(c)})
	wantUnlisted(t, a, f, fileReq("", path))
	if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, gz)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		md, err := a.Metadata(ctx, f, fileReq("", path))
		v, file := one(t, md)
		if err != nil || v.Package != "demo" || v.Version != "0:1.0-1" || len(file.Hashes) != 1 ||
			file.Hashes[0].Value != sum(c) || file.Source != "./"+path {
			t.Errorf("after apt update: %+v %+v, %v", v, file, err)
		}
	}
	if n := f.reads(amd64); n != 1 {
		t.Errorf("the index was read %d times, want 1", n)
	}
	for _, req := range []ecosystem.Request{fileReq("", "pool/bad.deb"), fileReq("", "pool/other.deb"),
		fileReqOn("n", "", path)} {
		wantUnlisted(t, a, f, req)
	}
	if _, err := a.Metadata(ctx, onlyGet{f}, fileReq("", path)); err == nil {
		t.Error("a fetcher that cannot decompress passed")
	}
}

func wantUnlisted(t *testing.T, a *Adapter, f ecosystem.Fetcher, req ecosystem.Request) {
	t.Helper()
	md, err := a.Metadata(context.Background(), f, req)
	if v, file := one(t, md); err != nil || v.Package != IndexPackage || v.Version != "0" || len(file.Hashes) != 0 {
		t.Errorf("%s on %s: %+v, %v, want it unlisted", req.Path, req.Mirror, md, err)
	}
}

// A client that read the index before the upstream changed it still gets a package of the old index while the
// cache holds it; the new index is read for a package only it names.
func TestPackageFileOldIndex(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	h := strings.Repeat("a", 64)
	gz := archive(f, deb{"old", "1", "pool/old.deb", h})
	a.Metadata(ctx, f, fileReq(IndexPackage, gz))
	a.Metadata(ctx, f, fileReq("", "pool/old.deb"))
	archive(f, deb{"new", "2", "pool/new.deb", h})
	a.Metadata(ctx, f, fileReq(IndexPackage, gz))
	for _, p := range []string{"pool/new.deb", "pool/old.deb"} {
		md, err := a.Metadata(ctx, f, fileReq("", p))
		if v, _ := one(t, md); err != nil || v.Package == IndexPackage {
			t.Errorf("%s: %+v, %v", p, md, err)
		}
	}
}

func TestPackageFileErrors(t *testing.T) {
	ctx := context.Background()
	text := packagesText(deb{"demo", "1", "pool/demo.deb", strings.Repeat("a", 64)})
	tests := []struct {
		name  string
		files []file
		index string
		code  string
	}{
		{"xz only", []file{{"main/binary-amd64/Packages", text}, {"main/binary-amd64/Packages.xz", text}},
			"dists/trixie/main/binary-amd64/Packages.xz", ecosystem.CodeFormatUnsupported},
		{"no unpacked checksum", []file{{"main/binary-amd64/Packages.gz", text}},
			"dists/trixie/main/binary-amd64/Packages.gz", ecosystem.CodeFormatUnsupported},
		{"wrong checksum", []file{{"main/binary-amd64/Packages", []byte("other")},
			{"main/binary-amd64/Packages.gz", text}}, "dists/trixie/main/binary-amd64/Packages.gz",
			ecosystem.CodeUpstreamUnavailable},
	}
	for _, tt := range tests {
		a, f := testAdapter(t), newFake()
		f.set(tt.index, text)
		f.set("dists/trixie/InRelease", releaseText("", tt.files...))
		if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, tt.index)); err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		_, err := a.Metadata(ctx, f, fileReq("", "pool/demo.deb"))
		wantCode(t, err, tt.code)
	}
}

// An index that cannot be read is passed over when another index names the package.
func TestPackageFileOtherIndex(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	c := []byte("x")
	gz := archive(f, deb{"demo", "1", "pool/demo.deb", sum(c)})
	a.Metadata(ctx, f, fileReq(IndexPackage, gz))
	f.set("dists/sid/main/binary-amd64/Packages.gz", []byte("broken"))
	f.set("dists/sid/InRelease", releaseText("", file{"main/binary-amd64/Packages", []byte("other")},
		file{"main/binary-amd64/Packages.gz", nil}))
	if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, "dists/sid/main/binary-amd64/Packages.gz")); err != nil {
		t.Fatal(err)
	}
	md, err := a.Metadata(ctx, f, fileReq("", "pool/demo.deb"))
	if v, _ := one(t, md); err != nil || v.Package != "demo" {
		t.Errorf("%+v, %v", md, err)
	}
	f.fail("dists/trixie/main/binary-amd64/Packages.gz", errors.New("down"))
	_, err = a.Metadata(ctx, f, fileReq("", "pool/none.deb"))
	wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
}

func TestFlatRepository(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	c := []byte("x")
	text := packagesText(deb{"demo", "1", "flat/demo_1_all.deb", sum(c)})
	f.set("flat/Packages", text)
	f.set("flat/Release", releaseText("", file{"Packages", text}))
	if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, "flat/Packages")); err != nil {
		t.Fatal(err)
	}
	md, err := a.Metadata(ctx, f, fileReq("", "flat/demo_1_all.deb"))
	if v, _ := one(t, md); err != nil || v.Package != "demo" {
		t.Errorf("%+v, %v", md, err)
	}
}

// An index that does not fit in types.apt.max_list_bytes refuses its packages with size-limit, reports
// ErrIndexFull once for the alert, and is not read again on the next request.
func TestPackageFileIndexFull(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	h := strings.Repeat("a", 64)
	gz := archive(f, deb{"a1", "1", "pool/1.deb", h}, deb{"a2", "1", "pool/2.deb", h})
	a.SetMaxListBytes(1)
	if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, gz)); err != nil {
		t.Fatal(err)
	}
	_, err := a.Metadata(ctx, f, fileReq("", "pool/1.deb"))
	wantCode(t, err, ecosystem.CodeSizeLimit)
	if !errors.Is(err, ecosystem.ErrIndexFull) {
		t.Errorf("the first refusal does not report ErrIndexFull: %v", err)
	}
	_, err = a.Metadata(ctx, f, fileReq("", "pool/1.deb"))
	wantCode(t, err, ecosystem.CodeSizeLimit)
	if errors.Is(err, ecosystem.ErrIndexFull) || f.reads(amd64) != 1 {
		t.Errorf("the second request: %v, index read %d times", err, f.reads(amd64))
	}
}
