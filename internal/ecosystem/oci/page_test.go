// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestPageQuery(t *testing.T) {
	a := New()
	tags, _ := a.Parse("GET", "a/tags/list", "")
	for raw, want := range map[string]string{"": "", "n=10": "n=10", "last=v1&n=5": "n=5&last=v1",
		"last=sha256-x.sig": "last=sha256-x.sig"} {
		if got, err := a.PageQuery(tags, raw); err != nil || got != want {
			t.Errorf("PageQuery(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"n=0", "n=10001", "n=010", "n=x", "n=1&n=2", "x=1", "last=-a", "n=%zz", "last="} {
		if got, err := a.PageQuery(tags, raw); err == nil {
			t.Errorf("PageQuery(%q) = %q", raw, got)
		}
	}
	refs, _ := a.Parse("GET", "a/referrers/"+digestA, "")
	for raw, want := range map[string]string{
		"": "",
		"artifactType=application/vnd.x%2Bjson&page=2": "artifactType=application%2Fvnd.x%2Bjson&page=2",
		"n=5&last=sha256:aa":                           "last=sha256%3Aaa&n=5",
	} {
		if got, err := a.PageQuery(refs, raw); err != nil || got != want {
			t.Errorf("referrers PageQuery(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"a=1&a=2", "1a=x", "a=1&b=2&c=3&d=4&e=5", "a=" + strings.Repeat("x", 256),
		"a=x%20y", "a=x%0Ay", "a=%zz", "a=" + strings.Repeat("x", 250) + "&b=" + strings.Repeat("x", 250) + "&c=" +
			strings.Repeat("x", 250) + "&d=" + strings.Repeat("x", 250) + "&e"} {
		if got, err := a.PageQuery(refs, raw); err == nil {
			t.Errorf("referrers PageQuery(%q) = %q", raw, got)
		}
	}
	manifest, _ := a.Parse("GET", "a/manifests/1", "")
	if got, err := a.PageQuery(manifest, "n=x&evil=1"); got != "" || err != nil {
		t.Errorf("a manifest kept its query: %q, %v", got, err)
	}
}

func TestNextPage(t *testing.T) {
	tg := target{repo: "library/a", end: endTags}
	for link, want := range map[string]string{
		`</v2/library/a/tags/list?n=2&last=b>; rel="next"`:                                            "n=2&last=b",
		`<https://r.example/v2/library/a/tags/list?last=b>; type="x"; rel=next`:                       "last=b",
		`</v2/library/a/tags/list?n=2&last=b>; rel="prev"`:                                            "",
		`</v2/library/a/tags/list?n=2&last=b>`:                                                        "",
		`</v2/other/tags/list?n=2>; rel="next"`:                                                       "",
		`</v2/library/a/tags/list>; rel="next"`:                                                       "",
		`</v2/library/a/tags/list?n=2&x=1>; rel="next"`:                                               "",
		`/v2/library/a/tags/list?n=2; rel="next"`:                                                     "",
		`<%zz>; rel="next"`:                                                                           "",
		`</v2/library/a/tags/list?n=2>; type="x"`:                                                     "",
		`</v2/library/a/tags/list?n=1>; rel="prev", </v2/library/a/tags/list?n=2&last=c>; rel="next"`: "n=2&last=c",
		`</v2/other/tags/list?n=1>; rel="next", </v2/library/a/tags/list?n=2>; rel="next"`:            "",
		"": "",
	} {
		if got := nextPage(link, tg); got != want {
			t.Errorf("nextPage(%q) = %q, want %q", link, got, want)
		}
	}
	refs := target{repo: "library/a", end: endReferrers, ref: digestA}
	for link, want := range map[string]string{
		`</v2/library/a/referrers/` + digestA + `?page=x2>; rel="next"`: "page=x2",
		`</v2/library/a/referrers/` + digestA + `?a=1&a=2>; rel="next"`: "",
		`</v2/library/a/tags/list?n=2>; rel="next"`:                     "",
		`</v2/library/a/referrers/sha256:00?page=x2>; rel="next"`:       "",
	} {
		if got := nextPage(link, refs); got != want {
			t.Errorf("referrers nextPage(%q) = %q, want %q", link, got, want)
		}
	}
}

// linkFake is a fakeFetcher that also answers with a Link header.
type linkFake struct {
	fakeFetcher
	link string
}

func (f *linkFake) GetLink(ctx context.Context, source, accept string) (io.ReadCloser, string, error) {
	rc, err := f.Get(ctx, source, accept)
	return rc, f.link, err
}

func TestTagListPages(t *testing.T) {
	page := `{"name":"a","tags":["1"]}`
	f := &linkFake{fakeFetcher: fakeFetcher{docs: map[string]string{"v2/a/tags/list?n=1": page}},
		link: `</v2/a/tags/list?n=1&last=1>; rel="next"`}
	req, _ := New().Parse("GET", "a/tags/list", "")
	req.Query = "n=1"
	md, err := New().Metadata(context.Background(), f, req)
	if err != nil || md.Next != "n=1&last=1" || string(md.Raw) != page {
		t.Errorf("%+v, %v", md, err)
	}
	req.Query = "n=2"
	if _, err := New().Metadata(context.Background(), f, req); err == nil {
		t.Error("a missing page passed")
	}
}

// TestReferrerPages: a page of the referrers keeps the next link of the upstream, as a query of the same path.
func TestReferrerPages(t *testing.T) {
	index := `{"schemaVersion":2,"mediaType":"` + MediaOCIIndex + `","manifests":[]}`
	f := &linkFake{fakeFetcher: fakeFetcher{docs: map[string]string{
		"v2/a/referrers/" + digestA + "?page=2": index}},
		link: `</v2/a/referrers/` + digestA + `?page=3>; rel="next"`}
	req, _ := New().Parse("GET", "a/referrers/"+digestA, "")
	req.Query = "page=2"
	md, err := New().Metadata(context.Background(), f, req)
	if err != nil || md.Next != "page=3" || string(md.Raw) != index || f.accept[0] != MediaOCIIndex {
		t.Errorf("%+v, %v", md, err)
	}
}

func TestByDigest(t *testing.T) {
	a := New()
	tag, _ := a.Parse("GET", "library/a/manifests/3", "")
	tag.AnonymousPull, tag.Private = true, true
	got, err := a.ByDigest(tag, digestA)
	if err != nil || got.Kind != ecosystem.KindFile || got.Form != ecosystem.FormManifest ||
		got.Path != "library/a/manifests/"+digestA || !got.AnonymousPull || !got.Private {
		t.Errorf("ByDigest = %+v, %v", got, err)
	}
	if _, err := a.ByDigest(tag, strings.TrimPrefix(digestA, "sha256:")); err == nil {
		t.Error("a digest without its algorithm passed")
	}
}
