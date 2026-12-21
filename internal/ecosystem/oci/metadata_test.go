// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// fakeFetcher answers Get from docs by source, and records the sources and the Accept headers it was asked for.
type fakeFetcher struct {
	docs   map[string]string
	asked  []string
	accept []string
}

func (f *fakeFetcher) Get(_ context.Context, source, accept string) (io.ReadCloser, error) {
	f.asked, f.accept = append(f.asked, source), append(f.accept, accept)
	d, ok := f.docs[source]
	if !ok {
		return nil, ecosystem.ErrNotFound
	}
	return io.NopCloser(strings.NewReader(d)), nil
}

// headFake is a fakeFetcher that also answers HEAD with the digest header.
type headFake struct {
	fakeFetcher
	header ecosystem.HeadAnswer
	err    error
}

func (f *headFake) Head(_ context.Context, source, accept string) (ecosystem.HeadAnswer, error) {
	f.asked, f.accept = append(f.asked, "HEAD "+source), append(f.accept, accept)
	return f.header, f.err
}

func metadataOf(t *testing.T, f ecosystem.Fetcher, path string) (ecosystem.Metadata, error) {
	t.Helper()
	req, err := New().Parse("GET", path, "")
	if err != nil {
		t.Fatal(err)
	}
	return New().Metadata(context.Background(), f, req)
}

func TestMetadataByDigest(t *testing.T) {
	f := &fakeFetcher{}
	for end, accept := range map[string]string{"manifests": ManifestAccept, "blobs": ""} {
		path := "library/alpine/" + end + "/" + digestA
		md, err := metadataOf(t, f, path)
		want := ecosystem.File{Path: path, Source: "v2/" + path,
			Hashes: []ecosystem.Hash{{Algorithm: HashSHA256, Value: strings.Repeat("a", 64)}}}
		if err != nil || len(md.Versions) != 1 || md.Versions[0].Version != digestA ||
			md.Versions[0].Package != "library/alpine" || len(md.Versions[0].Files) != 1 ||
			md.Versions[0].Files[0].Path != want.Path || md.Versions[0].Files[0].Source != want.Source ||
			md.Versions[0].Files[0].Hashes[0] != want.Hashes[0] || md.Versions[0].Files[0].Accept != accept {
			t.Errorf("%s: %+v, %v", end, md, err)
		}
	}
	if len(f.asked) != 0 {
		t.Errorf("a pull by digest asked the upstream: %v", f.asked)
	}
	if _, err := New().Metadata(context.Background(), f, ecosystem.Request{Path: "x"}); err == nil {
		t.Error("a path that is no request passed")
	}
}

func TestMetadataTagByHead(t *testing.T) {
	ok := ecosystem.HeadAnswer{Digest: digestA, ContentType: MediaOCIIndex + "; charset=utf-8"}
	f := &headFake{header: ok}
	md, err := metadataOf(t, f, "library/alpine/manifests/3")
	if err != nil || len(md.Versions) != 1 || md.Versions[0].Version != "3" ||
		md.Versions[0].Files[0].Path != "library/alpine/manifests/"+digestA ||
		md.Versions[0].Files[0].Source != "v2/library/alpine/manifests/"+digestA {
		t.Fatalf("%+v, %v", md, err)
	}
	if len(f.asked) != 1 || f.asked[0] != "HEAD v2/library/alpine/manifests/3" || f.accept[0] != ManifestAccept {
		t.Errorf("asked %v with %v", f.asked, f.accept)
	}
	for _, h := range []ecosystem.HeadAnswer{{}, {Digest: "sha512:x", ContentType: MediaOCIIndex},
		{Digest: digestA}, {Digest: digestA, ContentType: "text/html"}} {
		f := &headFake{header: h}
		if _, err := metadataOf(t, f, "a/manifests/3"); err == nil {
			t.Errorf("header %v passed", h)
		}
	}
	f = &headFake{err: ecosystem.ErrNotFound}
	if _, err := metadataOf(t, f, "a/manifests/3"); !errors.Is(err, ecosystem.ErrNotFound) {
		t.Errorf("a missing tag: %v", err)
	}
}

func TestMetadataTagByGet(t *testing.T) {
	manifest := `{"schemaVersion":2,"mediaType":"` + MediaOCIIndex + `","manifests":[]}`
	sum := sha256.Sum256([]byte(manifest))
	f := &fakeFetcher{docs: map[string]string{"v2/a/manifests/3": manifest,
		"v2/a/manifests/old": `{"schemaVersion":1}`}}
	md, err := metadataOf(t, f, "a/manifests/3")
	if want := "sha256:" + hex.EncodeToString(sum[:]); err != nil || md.Versions[0].Files[0].Hashes[0].Value !=
		strings.TrimPrefix(want, "sha256:") {
		t.Errorf("%+v, %v", md, err)
	}
	if _, err := metadataOf(t, f, "a/manifests/old"); err == nil {
		t.Error("a schema 1 manifest passed")
	}
	if _, err := metadataOf(t, f, "a/manifests/gone"); !errors.Is(err, ecosystem.ErrNotFound) {
		t.Errorf("a missing tag: %v", err)
	}
}

func TestMetadataLists(t *testing.T) {
	tags := `{"name":"a","tags":["1","latest","v1.0_rc-1"]}`
	index := `{"schemaVersion":2,"mediaType":"` + MediaOCIIndex + `","manifests":[]}`
	f := &fakeFetcher{docs: map[string]string{"v2/a/tags/list": tags, "v2/b/tags/list": "[",
		"v2/a/referrers/" + digestA: index, "v2/b/referrers/" + digestA: `{"schemaVersion":2,"mediaType":"` +
			MediaOCIManifest + `"}`, "v2/c/referrers/" + digestA: `{"manifests":[]}`}}
	md, err := metadataOf(t, f, "a/tags/list")
	if err != nil || !bytes.Equal(md.Raw, []byte(tags)) || len(md.Versions) != 0 {
		t.Errorf("tags: %+v, %v", md, err)
	}
	if _, err := metadataOf(t, f, "b/tags/list"); err == nil {
		t.Error("a broken tag list passed")
	}
	if _, err := metadataOf(t, f, "c/tags/list"); !errors.Is(err, ecosystem.ErrNotFound) {
		t.Errorf("a missing tag list: %v", err)
	}
	md, err = metadataOf(t, f, "a/referrers/"+digestA)
	if err != nil || string(md.Raw) != index || f.accept[len(f.accept)-1] != MediaOCIIndex {
		t.Errorf("referrers: %+v, %v", md, err)
	}
	for _, repo := range []string{"b", "c", "d"} {
		if _, err := metadataOf(t, f, repo+"/referrers/"+digestA); err == nil {
			t.Errorf("referrers of %s passed", repo)
		}
	}
	f.docs["v2/a/tags/list"] = `{"tags":["` + strings.Repeat("a", maxTagList) + `"]}`
	if _, err := metadataOf(t, f, "a/tags/list"); err == nil {
		t.Error("a tag list above the limit passed")
	}
}

// TestTagListCheck: a tag list is one of the repository with valid tags and each key once; "tags": null is sent as
// an empty list.
func TestTagListCheck(t *testing.T) {
	f := &fakeFetcher{docs: map[string]string{}}
	for _, bad := range []string{`{"name":"a","tags":["1","-bad"]}`, `{"name":"b","tags":["1"]}`,
		`{"name":"a","tags":["1"],"tags":["2"]}`, `{"name":"a","Tags":["1"]}`, `{"Name":"a","tags":["1"]}`,
		`{"name":"a"}`, `{"tags":["1"]}`, `null`, `["1"]`, `{"name":"a","tags":[null]}`,
		`{"name":null,"tags":["1"]}`} {
		f.docs["v2/a/tags/list"] = bad
		if _, err := metadataOf(t, f, "a/tags/list"); err == nil {
			t.Errorf("the tag list %s passed", bad)
		}
	}
	for list, want := range map[string]string{`{"name":"a","tags":[]}`: `{"name":"a","tags":[]}`,
		`{"name":"a", "tags" : null}`: `{"name":"a","tags":[]}`} {
		f.docs["v2/a/tags/list"] = list
		if md, err := metadataOf(t, f, "a/tags/list"); err != nil || string(md.Raw) != want {
			t.Errorf("the tag list %s: %s, %v", list, md.Raw, err)
		}
	}
}
