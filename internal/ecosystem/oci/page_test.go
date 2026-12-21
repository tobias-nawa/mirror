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
	f := &linkFake{fakeFetcher: fakeFetcher{docs: map[string]string{"v2/a/tags/list?n=1": `{"tags":["1"]}`}},
		link: `</v2/a/tags/list?n=1&last=1>; rel="next"`}
	req, _ := New().Parse("GET", "a/tags/list", "")
	req.Query = "n=1"
	md, err := New().Metadata(context.Background(), f, req)
	if err != nil || md.Next != "n=1&last=1" || string(md.Raw) != `{"tags":["1"]}` {
		t.Errorf("%+v, %v", md, err)
	}
	req.Query = "n=2"
	if _, err := New().Metadata(context.Background(), f, req); err == nil {
		t.Error("a missing page passed")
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
