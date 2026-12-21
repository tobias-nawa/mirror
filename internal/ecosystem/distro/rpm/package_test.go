// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// entry is what the metadata of a package file should name: the package, the version, and the hash, "" for none.
type entry struct{ pkg, version, hash string }

// want checks that the metadata of path names the package and version of w, with its hash.
func want(t *testing.T, a *Adapter, f ecosystem.Fetcher, path string, w entry) {
	t.Helper()
	pkg, version, h := w.pkg, w.version, w.hash
	md, err := a.Metadata(context.Background(), f, fileReq(path))
	if err != nil || len(md.Versions) != 1 || len(md.Versions[0].Files) != 1 {
		t.Fatalf("Metadata(%s) = %+v, %v", path, md, err)
	}
	v, file := md.Versions[0], md.Versions[0].Files[0]
	if v.Package != pkg || v.Version != version || file.Path != path || file.Source != "./"+path {
		t.Errorf("Metadata(%s) = %s %s %+v, want %s %s", path, v.Package, v.Version, file, pkg, version)
	}
	switch {
	case h == "" && file.Hashes != nil:
		t.Errorf("Metadata(%s) states a hash: %+v", path, file.Hashes)
	case h != "" && (len(file.Hashes) != 1 || file.Hashes[0].Value != h):
		t.Errorf("Metadata(%s) hashes = %+v, want %s", path, file.Hashes, h)
	}
}

func TestPackageListed(t *testing.T) {
	a, f := testAdapter(t), newFake()
	h1, h2 := strings.Repeat("1", 64), strings.Repeat("2", 128)
	primary := repo(f, "f/44/",
		pkg{name: "demo", ver: "1.0", rel: "1", href: "Packages/d/demo-1.0-1.noarch.rpm", sum: h1},
		pkg{name: "ep", epoch: "2", ver: "1", rel: "1", href: "Packages/e/ep-1-1.noarch.rpm", alg: HashSHA512, sum: h2},
		pkg{name: "old", ver: "1", rel: "1", href: "Packages/o/old-1-1.noarch.rpm", alg: "md5",
			sum: strings.Repeat("3", 32)},
	)
	want(t, a, f, "f/44/Packages/d/demo-1.0-1.noarch.rpm", entry{"demo", "0:1.0-1", h1})
	want(t, a, f, "f/44/Packages/e/ep-1-1.noarch.rpm", entry{"ep", "2:1-1", h2})
	want(t, a, f, "f/44/Packages/o/old-1-1.noarch.rpm", entry{"old", "0:1-1", ""})
	if n := f.count(primary); n != 1 {
		t.Errorf("the package list was read %d times, want 1", n)
	}
	// A folder is passed over after its second 404; a third request does not ask it.
	want(t, a, f, "f/44/Packages/d/demo-1.0-1.noarch.rpm", entry{"demo", "0:1.0-1", h1})
	for _, dir := range []string{"f/44/Packages/d/", "f/44/Packages/"} {
		if n := f.count(dir + "repodata/repomd.xml"); n != 2 {
			t.Errorf("%s was asked %d times, want 2", dir, n)
		}
	}
	// Not listed: no name or version is taken from the file name.
	want(t, a, f, "f/44/Packages/n/new-2.0-1.fc44.x86_64.rpm", entry{RepodataPackage, "0", ""})
	// No repository within reach.
	want(t, a, f, "a/b/c/d/e/f.rpm", entry{RepodataPackage, "0", ""})
}

func TestPackageSkipped(t *testing.T) {
	a, f := testAdapter(t), newFake()
	h := strings.Repeat("1", 64)
	repo(f, "",
		pkg{name: "a b", ver: "1", rel: "1", href: "badname.rpm", sum: h},
		pkg{name: "v", ver: "1", rel: "", href: "badversion.rpm", sum: h},
		pkg{name: "far", ver: "1", rel: "1", href: "far.rpm", sum: h, base: "https://x.example/"},
		pkg{name: "twice", ver: "1", rel: "1", href: "twice.rpm", sum: h},
		pkg{name: "twice", ver: "1", rel: "1", href: "twice.rpm", sum: strings.Repeat("2", 64)},
		pkg{name: "a b", ver: "1", rel: "1", href: "refusedfirst.rpm", sum: h},
		pkg{name: "good", ver: "1", rel: "1", href: "refusedfirst.rpm", sum: h},
		pkg{name: "nohref", ver: "1", rel: "1", href: "", sum: h},
	)
	for _, p := range []string{"badname.rpm", "badversion.rpm", "far.rpm", "refusedfirst.rpm"} {
		want(t, a, f, p, entry{RepodataPackage, "0", ""})
	}
	want(t, a, f, "twice.rpm", entry{"twice", "0:1-1", ""})
}

// A location the current list names but refuses never falls back to a list read before.
func TestRefusedNoFallback(t *testing.T) {
	a, f := testAdapter(t), newFake()
	h := strings.Repeat("1", 64)
	repo(f, "", pkg{name: "demo", ver: "1", rel: "1", href: "demo.rpm", sum: h})
	want(t, a, f, "demo.rpm", entry{"demo", "0:1-1", h})
	repo(f, "", pkg{name: "demo", ver: "1", rel: "1", href: "demo.rpm", sum: h, base: "https://x.example/"})
	want(t, a, f, "demo.rpm", entry{RepodataPackage, "0", ""})
}

// What the adapter remembers for one mirror never changes the answers of another, even for the same folder.
func TestMirrorsApart(t *testing.T) {
	a := testAdapter(t)
	h := strings.Repeat("1", 64)
	fa, fb := newFake(), newFake()
	repo(fb, "x/", pkg{name: "demo", ver: "1", rel: "1", href: "demo.rpm", sum: h})
	// The client of mirror a makes x/ absent there.
	for range 3 {
		if _, err := a.Metadata(context.Background(), fa, fileReqOn("a", "x/demo.rpm")); err != nil {
			t.Fatal(err)
		}
	}
	md, err := a.Metadata(context.Background(), fb, fileReqOn("b", "x/demo.rpm"))
	if err != nil || md.Versions[0].Package != "demo" {
		t.Fatalf("mirror b after mirror a missed x/: %+v, %v", md, err)
	}
	// The list mirror b read is not a list of the same folder on mirror a.
	repo(fa, "x/", pkg{name: "other", ver: "1", rel: "1", href: "other.rpm", sum: h})
	md, err = a.Metadata(context.Background(), fa, fileReqOn("a", "x/demo.rpm"))
	if err != nil || md.Versions[0].Package != RepodataPackage {
		t.Fatalf("mirror a found a package of mirror b's list: %+v, %v", md, err)
	}
	// Mirror b's own list read before still answers.
	repo(fb, "x/", pkg{name: "other", ver: "1", rel: "1", href: "other.rpm", sum: h})
	md, err = a.Metadata(context.Background(), fb, fileReqOn("b", "x/demo.rpm"))
	if err != nil || md.Versions[0].Package != "demo" {
		t.Fatalf("mirror b lost its own list: %+v, %v", md, err)
	}
	// A request without its mirror is refused.
	if _, err := a.Metadata(context.Background(), fb, ecosystem.Request{Kind: ecosystem.KindFile,
		Path: "x/demo.rpm"}); err == nil {
		t.Error("a request without a mirror passed")
	}
}

func TestPackageWalkStops(t *testing.T) {
	a, f := testAdapter(t), newFake()
	repo(f, "", pkg{name: "demo", ver: "1", rel: "1", href: "a/demo.rpm", sum: strings.Repeat("1", 64)})
	f.errs["./a/repodata/repomd.xml"] = ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "down")
	_, err := a.Metadata(context.Background(), f, fileReq("a/demo.rpm"))
	wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
	if _, err := a.Metadata(context.Background(), onlyGet{f}, fileReq("a/demo.rpm")); err == nil {
		t.Error("a fetcher that cannot decompress passed")
	}
}

func TestPackageListRefused(t *testing.T) {
	h := strings.Repeat("a", 64)
	listed := primaryXML(pkg{name: "demo", ver: "1", rel: "1", href: "demo.rpm", sum: h})
	tests := []struct {
		name   string
		repomd []byte
		list   []byte
		code   string
	}{
		{"no primary", repomdXML(data{typ: "other", href: "repodata/o.xml", alg: HashSHA256, sum: h}), nil,
			ecosystem.CodeUpstreamUnavailable},
		{"primary name with a space", repomdXML(data{typ: "primary", href: "repodata/p q.xml", alg: HashSHA256,
			sum: h}), nil, ecosystem.CodeUpstreamUnavailable},
		{"zchunk", repomdXML(data{typ: "primary", href: "repodata/p.xml.zck", alg: HashSHA256, sum: h,
			openAlg: HashSHA256, openSum: sum(listed)}), listed, ecosystem.CodeFormatUnsupported},
		{"zstd", repomdXML(data{typ: "primary", href: "repodata/p.xml.zst", alg: HashSHA256, sum: h,
			openAlg: HashSHA256, openSum: sum(listed)}), listed, ecosystem.CodeFormatUnsupported},
		{"sha1 open checksum", repomdXML(data{typ: "primary", href: "repodata/p.xml.gz", alg: HashSHA256, sum: h,
			openAlg: "sha1", openSum: h[:40]}), listed, ecosystem.CodeFormatUnsupported},
		{"no open checksum", repomdXML(data{typ: "primary", href: "repodata/p.xml.gz", alg: HashSHA256, sum: h}),
			listed, ecosystem.CodeFormatUnsupported},
		{"open checksum differs", repomdXML(data{typ: "primary", href: "repodata/p.xml.gz", alg: HashSHA256,
			sum: h, openAlg: HashSHA256, openSum: h}), listed, ecosystem.CodeUpstreamUnavailable},
		{"plain list differs", repomdXML(data{typ: "primary", href: "repodata/p.xml", alg: HashSHA256, sum: h}),
			listed, ecosystem.CodeUpstreamUnavailable},
		{"list missing", repomdXML(data{typ: "primary", href: "repodata/p.xml", alg: HashSHA256, sum: h}), nil,
			ecosystem.CodeNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, f := testAdapter(t), newFake()
			f.set("repodata/repomd.xml", tt.repomd)
			for _, n := range []string{"p.xml", "p.xml.gz", "p.xml.zst", "p.xml.zck"} {
				if tt.list != nil {
					f.set("repodata/"+n, tt.list)
				}
			}
			_, err := a.Metadata(context.Background(), f, fileReq("demo.rpm"))
			if tt.code == ecosystem.CodeNotFound {
				if !errors.Is(err, ecosystem.ErrNotFound) {
					t.Fatalf("err = %v", err)
				}
				return
			}
			wantCode(t, err, tt.code)
		})
	}
}

// listErr returns the error of reading list as the package list of a repository.
func listErr(t *testing.T, a *Adapter, list []byte) error {
	t.Helper()
	f := newFake()
	f.set("repodata/p.xml.gz", list)
	f.set("repodata/repomd.xml", repomdXML(data{typ: "primary", href: "repodata/p.xml.gz", alg: HashSHA256,
		sum: strings.Repeat("a", 64), openAlg: HashSHA256, openSum: sum(list)}))
	_, err := a.Metadata(context.Background(), f, fileReq("demo.rpm"))
	return err
}

func TestPrimaryBroken(t *testing.T) {
	a := testAdapter(t)
	good := pkg{name: "demo", ver: "1", rel: "1", href: "demo.rpm", sum: strings.Repeat("1", 64)}
	tests := map[string]struct {
		list []byte
		code string
	}{
		"empty":         {nil, ecosystem.CodeUpstreamUnavailable},
		"other root":    {[]byte("<repomd></repomd>"), ecosystem.CodeUpstreamUnavailable},
		"broken":        {[]byte("<metadata><package type=\"rpm\"><name>"), ecosystem.CodeUpstreamUnavailable},
		"not xml":       {[]byte("<metadata>&bogus;</metadata>"), ecosystem.CodeUpstreamUnavailable},
		"source rpm":    {[]byte(`<metadata><package type="src"></package></metadata>`), ecosystem.CodeUpstreamUnavailable},
		"long text":     {[]byte("<metadata>" + strings.Repeat("x", maxRun+1) + "</metadata>"), ecosystem.CodeSizeLimit},
		"comment":       {[]byte("<metadata><!-- x --></metadata>"), ecosystem.CodeUpstreamUnavailable},
		"cdata":         {[]byte("<metadata><package type=\"rpm\"><name><![CDATA[a]]></name></package></metadata>"), ecosystem.CodeUpstreamUnavailable},
		"doctype":       {[]byte("<!DOCTYPE metadata><metadata/>"), ecosystem.CodeUpstreamUnavailable},
		"late pi":       {[]byte("<metadata><?x y?></metadata>"), ecosystem.CodeUpstreamUnavailable},
		"deep":          {[]byte("<metadata>" + strings.Repeat("<a>", maxDepth) + strings.Repeat("</a>", maxDepth) + "</metadata>"), ecosystem.CodeSizeLimit},
		"package text":  {[]byte(`<metadata><package type="rpm"><checksum>` + strings.Repeat(strings.Repeat("a", maxRun-16)+"<x/>", maxPackageText/(maxRun-16)+1) + "</checksum></package></metadata>"), ecosystem.CodeSizeLimit},
		"long in a tag": {[]byte(`<metadata><package type="rpm"><name>` + strings.Repeat("x", maxRun+1)), ecosystem.CodeSizeLimit},
		"two locations": {[]byte(`<metadata><package type="rpm"><location href="a.rpm"/><location href="b.rpm"/></package></metadata>`), ecosystem.CodeUpstreamUnavailable},
		"attributes":    {attrList(` x="`+strings.Repeat("a", maxRun-16)+`"`, maxPackageText/(maxRun-16)+1), ecosystem.CodeSizeLimit},
		"many attrs":    {attrList(manyAttrs(maxPackageText/attrCost/16+1), 16), ecosystem.CodeSizeLimit},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) { wantCode(t, listErr(t, a, tt.list), tt.code) })
	}
	// A list checked with sha512.
	f := newFake()
	list := primaryXML(good)
	f.set("repodata/p.xml.gz", list)
	f.set("repodata/repomd.xml", repomdXML(data{typ: "primary", href: "repodata/p.xml.gz", alg: HashSHA256,
		sum: strings.Repeat("a", 64), openAlg: HashSHA512, openSum: hex.EncodeToString(sha512Sum(list))}))
	want(t, a, f, "demo.rpm", entry{"demo", "0:1-1", good.sum})
	a.maxPackages = 1
	two := primaryXML(good, pkg{name: "b", ver: "1", rel: "1", href: "b.rpm", sum: good.sum})
	wantCode(t, listErr(t, a, two), ecosystem.CodeSizeLimit)
}

// attrList returns a package list with one package that has n elements, each with the attributes attrs.
func attrList(attrs string, n int) []byte {
	return []byte(`<metadata><package type="rpm"><location href="a.rpm"/>` + strings.Repeat("<x"+attrs+"/>", n) +
		"</package></metadata>")
}

// manyAttrs returns n empty attributes with distinct names.
func manyAttrs(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, " a%d=\"\"", i)
	}
	return b.String()
}

func TestRecentList(t *testing.T) {
	a, f := testAdapter(t), newFake()
	h := strings.Repeat("1", 64)
	repo(f, "", pkg{name: "demo", ver: "1", rel: "1", href: "demo-1.rpm", sum: h})
	want(t, a, f, "demo-1.rpm", entry{"demo", "0:1-1", h})
	// The upstream moves on; a client that read the old repomd.xml still gets the old package.
	repo(f, "", pkg{name: "demo", ver: "2", rel: "1", href: "demo-2.rpm", sum: h})
	want(t, a, f, "demo-2.rpm", entry{"demo", "0:2-1", h})
	want(t, a, f, "demo-1.rpm", entry{"demo", "0:1-1", h})
	for i := range recentPerRoot + 1 {
		a.recent.add("", string(rune('a'+i)))
	}
	if n := len(a.recent.roots[""]); n != recentPerRoot {
		t.Errorf("a repository keeps %d lists, want %d", n, recentPerRoot)
	}
	clear(a.recent.roots)
	for i := range maxRecentRoot {
		a.recent.add(strings.Repeat("x", i+1)+"/", "k")
	}
	if n := len(a.recent.roots); n != maxRecentRoot {
		t.Errorf("%d repositories kept, want %d", n, maxRecentRoot)
	}
	a.recent.add("new/", "k")
	if n := len(a.recent.roots); n != 1 {
		t.Errorf("a full table is not cleared: %d", n)
	}
}
func TestRefuse(t *testing.T) {
	a := testAdapter(t)
	r := a.Refuse(ecosystem.Request{}, "hash-missing", "line\x1b[31m\ttwo\n"+strings.Repeat("x", 2*maxMessageBytes))
	if r.Status != 403 || r.ContentType != MediaText || len(r.Body) > maxMessageBytes+1 ||
		!strings.HasPrefix(string(r.Body), "hash-missing: line [31m two\nxxx") {
		t.Errorf("Refuse = %d %q %q", r.Status, r.ContentType, r.Body)
	}
	for code, status := range map[string]int{"not-found": 404, "format-unsupported": 502, "no-quorum": 503,
		"deny-list": 403, "ok": 500} {
		if got := statusOf(code); got != status {
			t.Errorf("statusOf(%q) = %d, want %d", code, got, status)
		}
	}
}

func sha512Sum(b []byte) []byte {
	s := sha512.Sum512(b)
	return s[:]
}

// The guard sees "<!" and "<?" also when a read ends between the two bytes.
func TestRunGuardSplit(t *testing.T) {
	read := func(s string) error {
		_, err := io.ReadAll(&runGuard{r: iotest.OneByteReader(strings.NewReader(s))})
		return err
	}
	if err := read(`<?xml version="1.0"?><a b="c>d"/>`); err != nil {
		t.Errorf("a declaration at the start: %v", err)
	}
	for _, s := range []string{"<a><!-- x --></a>", "<a><?pi?></a>", " <?xml?>"} {
		if err := read(s); err != errMarkup {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// Above types.rpm.max_list_bytes a list is refused with ErrIndexFull, and then with the same code, without
// being read again, until minIdle passed.
func TestMaxListed(t *testing.T) {
	a := testAdapter(t)
	a.SetMaxListBytes(1)
	h := strings.Repeat("1", 64)
	two := primaryXML(pkg{name: "a", ver: "1", rel: "1", href: "demo.rpm", sum: h},
		pkg{name: "b", ver: "1", rel: "1", href: "b.rpm", sum: h})
	err := listErr(t, a, two)
	wantCode(t, err, ecosystem.CodeSizeLimit)
	if !errors.Is(err, ecosystem.ErrIndexFull) {
		t.Errorf("err = %v, want ErrIndexFull", err)
	}
	a.SetMaxListBytes(1 << 20)
	err = listErr(t, a, two)
	wantCode(t, err, ecosystem.CodeSizeLimit)
	if errors.Is(err, ecosystem.ErrIndexFull) {
		t.Errorf("a refused list was read again at once: %v", err)
	}
}

// The weight of an index is its string bytes and a fixed cost per entry.
func TestIndexWeight(t *testing.T) {
	idx := &index{files: map[string]pkgFile{
		"a.rpm": {name: "a", version: "0:1-1", alg: HashSHA256, sum: "ff"},
		"b.rpm": {},
	}}
	want := int64(indexCost + 2*entryCost + len("a.rpm") + len("a") + len("0:1-1") + len(HashSHA256) + 2 + len("b.rpm"))
	if got := idx.weight(); got != want {
		t.Errorf("weight = %d, want %d", got, want)
	}
}
