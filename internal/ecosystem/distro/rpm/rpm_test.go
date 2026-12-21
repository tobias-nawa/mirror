// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestNew(t *testing.T) {
	if _, err := New(Options{Normalize: normalize}); err == nil {
		t.Error("New passed without a version rule")
	}
	if _, err := New(Options{VersionKey: versionKey}); err == nil {
		t.Error("New passed without a normalizer")
	}
	a, err := New(Options{Normalize: normalize, VersionKey: versionKey})
	if err != nil || a.now == nil {
		t.Fatalf("New = %v, %v", a, err)
	}
	if a.Type() != "rpm" || a.Rewrites() {
		t.Errorf("Type = %q, Rewrites = %v", a.Type(), a.Rewrites())
	}
	if err := a.Render(nil, ecosystem.Request{}, ecosystem.Metadata{}, nil, ""); err == nil {
		t.Error("Render passed")
	}
}

func TestParse(t *testing.T) {
	a := testAdapter(t)
	tests := []struct {
		path string
		kind ecosystem.Kind
		pkg  string
		form string
	}{
		{"repodata/repomd.xml", ecosystem.KindMetadata, "", MediaRepomd},
		{"f/44/repodata/repomd.xml.asc", ecosystem.KindMetadata, "", MediaSignature},
		{"repodata/repomd.xml.key", ecosystem.KindMetadata, "", MediaKeys},
		{"repodata/abc-primary.xml.gz", ecosystem.KindFile, RepodataPackage, ""},
		{"f/repodata/abc-comps.xml", ecosystem.KindFile, RepodataPackage, ""},
		{"Packages/d/demo-1-1.noarch.rpm", ecosystem.KindFile, "", ""},
		{"demo.rpm", ecosystem.KindFile, "", ""},
	}
	for _, tt := range tests {
		req, err := a.Parse("GET", tt.path, "")
		if err != nil || req.Kind != tt.kind || req.Package != tt.pkg || req.Form != tt.form || req.Path != tt.path {
			t.Errorf("Parse(%q) = %+v, %v", tt.path, req, err)
		}
	}
	for _, p := range []string{"", ".rpm", "Packages/readme.txt", "repodata", "xrepodata/repomd.xml", "a/../b.rpm",
		"/repodata/repomd.xml", "a b.rpm", "a?b.rpm"} {
		if _, err := a.Parse("GET", p, ""); err == nil {
			t.Errorf("Parse(%q) passed", p)
		} else {
			wantCode(t, err, ecosystem.CodeNotFound)
		}
	}
	if _, err := a.Parse("HEAD", "demo.rpm", ""); err != nil {
		t.Errorf("HEAD: %v", err)
	}
	if _, err := a.Parse("PUT", "demo.rpm", ""); err == nil {
		t.Error("PUT passed")
	}
}

func TestParseRepomd(t *testing.T) {
	h := strings.Repeat("a", 64)
	md, err := parseRepomd(repomdXML(
		data{typ: "primary", href: "repodata/p.xml.gz", alg: HashSHA256, sum: h},
		data{typ: "filelists", href: "repodata/f.xml.gz", alg: "sha1", sum: h[:40]},
		data{typ: "other", href: "elsewhere/o.xml.gz", alg: HashSHA256, sum: h},
		data{typ: "x1", href: "repodata/a/b.xml", alg: HashSHA256, sum: h},
		data{typ: "x2", href: "repodata/..", alg: HashSHA256, sum: h},
		data{typ: "x3", href: "repodata/", alg: HashSHA256, sum: h},
	))
	if err != nil || md.primary != "p.xml.gz" || len(md.byName) != 2 {
		t.Fatalf("parseRepomd = %+v, %v", md, err)
	}
	based := strings.Replace(string(repomdXML(data{typ: "primary", href: "repodata/p.xml", alg: HashSHA256,
		sum: h})), "<location ", `<location xml:base="https://x.example/" `, 1)
	if md, err := parseRepomd([]byte(based)); err != nil || len(md.byName) != 0 || md.primary != "" {
		t.Errorf("a location with xml:base: %+v, %v", md, err)
	}
	bad := map[string][]byte{
		"not xml":    []byte("<repomd"),
		"other root": []byte("<metadata></metadata>"),
		"name twice": repomdXML(data{typ: "a", href: "repodata/x"}, data{typ: "b", href: "repodata/x"}),
		"type twice": repomdXML(data{typ: "a", href: "repodata/x"}, data{typ: "a", href: "repodata/y"}),
		"too many":   []byte("<repomd>" + strings.Repeat("<data/>", maxDataEntries+1) + "</repomd>"),
	}
	for name, raw := range bad {
		if _, err := parseRepomd(raw); err == nil {
			t.Errorf("%s: parseRepomd passed", name)
		}
	}
}

func TestChecksumHash(t *testing.T) {
	h := strings.Repeat("A", 64)
	if alg, v, ok := (checksum{Type: HashSHA256, Value: " " + h + "\n"}).hash(); !ok || alg != HashSHA256 ||
		v != strings.ToLower(h) {
		t.Errorf("hash = %q, %q, %v", alg, v, ok)
	}
	if _, _, ok := (checksum{Type: HashSHA512, Value: strings.Repeat("0", 128)}).hash(); !ok {
		t.Error("sha512 refused")
	}
	for _, c := range []checksum{{"sha1", h[:40]}, {"md5", h[:32]}, {HashSHA256, h[:63]}, {HashSHA256, h[:63] + "g"},
		{HashSHA512, h}, {"", ""}} {
		if _, _, ok := c.hash(); ok {
			t.Errorf("hash(%+v) passed", c)
		}
	}
}

func TestMetadataPassThrough(t *testing.T) {
	a, f := testAdapter(t), newFake()
	raw := repomdXML(data{typ: "primary", href: "repodata/p.xml", alg: HashSHA256, sum: strings.Repeat("a", 64)})
	f.set("r/repodata/repomd.xml", raw)
	f.set("r/repodata/repomd.xml.asc", []byte("sig"))
	md, err := a.Metadata(context.Background(), f, ecosystem.Request{Kind: ecosystem.KindMetadata,
		Path: "r/repodata/repomd.xml"})
	if err != nil || string(md.Raw) != string(raw) {
		t.Errorf("repomd.xml = %q, %v", md.Raw, err)
	}
	md, err = a.Metadata(context.Background(), f, ecosystem.Request{Kind: ecosystem.KindMetadata,
		Path: "r/repodata/repomd.xml.asc"})
	if err != nil || string(md.Raw) != "sig" {
		t.Errorf("repomd.xml.asc = %q, %v", md.Raw, err)
	}
	_, err = a.Metadata(context.Background(), f, ecosystem.Request{Kind: ecosystem.KindMetadata,
		Path: "r/repodata/repomd.xml.key"})
	if !errors.Is(err, ecosystem.ErrNotFound) {
		t.Errorf("missing key: %v", err)
	}
	f.set("bad/repodata/repomd.xml", []byte("<html>"))
	_, err = a.Metadata(context.Background(), f, ecosystem.Request{Kind: ecosystem.KindMetadata,
		Path: "bad/repodata/repomd.xml"})
	wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
	f.set("big/repodata/repomd.xml", []byte(strings.Repeat(" ", maxRepomdBytes+1)))
	_, err = a.Metadata(context.Background(), f, ecosystem.Request{Kind: ecosystem.KindMetadata,
		Path: "big/repodata/repomd.xml"})
	wantCode(t, err, ecosystem.CodeSizeLimit)
	_, err = a.Metadata(context.Background(), f, fileReq("../x.rpm"))
	wantCode(t, err, ecosystem.CodeNotFound)
}

func TestMetadataRepodataFile(t *testing.T) {
	a, f := testAdapter(t), newFake()
	h := strings.Repeat("b", 64)
	f.set("repodata/repomd.xml", repomdXML(data{typ: "primary", href: "repodata/p.xml.gz", alg: HashSHA256, sum: h},
		data{typ: "other", href: "repodata/o.xml.gz", alg: "sha1", sum: h[:40]}))
	req := ecosystem.Request{Kind: ecosystem.KindFile, Package: RepodataPackage, Path: "repodata/p.xml.gz"}
	md, err := a.Metadata(context.Background(), f, req)
	if err != nil || len(md.Versions) != 1 {
		t.Fatalf("Metadata = %+v, %v", md, err)
	}
	v := md.Versions[0]
	if v.Package != RepodataPackage || v.Version != h || len(v.Files) != 1 || v.Files[0].Path != req.Path ||
		v.Files[0].Source != "./repodata/p.xml.gz" || len(v.Files[0].Hashes) != 1 || v.Files[0].Hashes[0].Value != h {
		t.Errorf("version = %+v", v)
	}
	for _, p := range []string{"repodata/o.xml.gz", "repodata/none.xml"} {
		req.Path = p
		md, err := a.Metadata(context.Background(), f, req)
		if err != nil || md.Versions[0].Version != "0" || md.Versions[0].Files[0].Hashes != nil {
			t.Errorf("%s: %+v, %v", p, md, err)
		}
	}
	req.Path = "x/repodata/p.xml.gz"
	if _, err := a.Metadata(context.Background(), f, req); !errors.Is(err, ecosystem.ErrNotFound) {
		t.Errorf("no repomd.xml: %v", err)
	}
}
