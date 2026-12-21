// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/store"
)

// tagAdapter is a fake adapter with tags: "tag/<pkg>:<tag>" is a tag whose digest is the upstream document
// "tags/<pkg>/<tag>", and "digest/<pkg>@<digest>" the manifest of the digest at "manifests/<digest>". Every other
// path is one of fakeAdapter.
type tagAdapter struct {
	*fakeAdapter
	// versions is the number of versions the metadata of a tag names; 0 means one.
	versions int
}

func (a *tagAdapter) Parse(method, path, accept string) (ecosystem.Request, error) {
	if rest, ok := strings.CutPrefix(path, "tag/"); ok {
		pkg, tag, _ := strings.Cut(rest, ":")
		return ecosystem.Request{Kind: ecosystem.KindMetadata, Package: pkg, Version: tag, Path: path,
			Form: ecosystem.FormManifest}, nil
	}
	if rest, ok := strings.CutPrefix(path, "digest/"); ok {
		pkg, d, _ := strings.Cut(rest, "@")
		return ecosystem.Request{Kind: ecosystem.KindFile, Package: pkg, Version: d, Path: path,
			Form: ecosystem.FormManifest}, nil
	}
	return a.fakeAdapter.Parse(method, path, accept)
}

func (a *tagAdapter) Metadata(ctx context.Context, f ecosystem.Fetcher,
	req ecosystem.Request) (ecosystem.Metadata, error) {
	digest := req.Version
	if req.Kind == ecosystem.KindMetadata {
		rc, err := f.Get(ctx, "tags/"+req.Package+"/"+req.Version, "")
		if err != nil {
			return ecosystem.Metadata{}, err
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		if err != nil {
			return ecosystem.Metadata{}, err
		}
		digest = string(b)
	}
	v := ecosystem.Version{Package: req.Package, Version: req.Version, Files: []ecosystem.File{{
		Path: "digest/" + req.Package + "@" + digest, Source: "manifests/" + digest,
		Hashes: []ecosystem.Hash{{Algorithm: algSHA256, Value: strings.TrimPrefix(digest, "sha256:")}}}}}
	return ecosystem.Metadata{Versions: slices.Repeat([]ecosystem.Version{v}, max(a.versions, 1))}, nil
}

func (a *tagAdapter) ByDigest(req ecosystem.Request, digest string) (ecosystem.Request, error) {
	if !strings.HasPrefix(digest, "sha256:") || len(digest) != 71 {
		return ecosystem.Request{}, errors.New("not a digest")
	}
	return a.Parse(http.MethodGet, "digest/"+req.Package+"@"+digest, "")
}

// tagEnv is an OCI mirror with the tag adapter and the manifests manifestA, manifestB, and manifestC.
func tagEnv(t *testing.T, configure func(*config.Settings)) (*env, *tagAdapter) {
	e := newEnv(t, "oci", configure)
	for _, m := range []string{manifestA, manifestB, manifestC} {
		e.up.set("/manifests/"+digestOf(m), upDoc{body: []byte(m)})
	}
	return e, &tagAdapter{fakeAdapter: e.adapter}
}

// manifestA and manifestB are manifests of the fake adapter, whose bytes are their media type.
var manifestA, manifestB, manifestC = ecosystem.ManifestMediaTypes[0], ecosystem.ManifestMediaTypes[1],
	ecosystem.ManifestMediaTypes[2]

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// pointTag points the tag of pkg at the manifest m on the upstream.
func pointTag(e *env, tag, m string) { e.up.set("/tags/pkg/"+tag, upDoc{body: []byte(digestOf(m))}) }

// pullTag asks for the tag and returns the digest of the answer, or its refusal code.
func pullTag(t *testing.T, e *env, a ecosystem.Adapter, tag string) string {
	t.Helper()
	ctx := WithClientAddress(context.Background(), netip.MustParseAddr("127.0.0.1"))
	ans := e.core.Serve(ctx, ecosystem.Pull{Adapter: a, Mirror: "main", Method: http.MethodGet,
		Path: "tag/pkg:" + tag, Token: ecosystem.NewToken(goodToken)})
	if ans.Body != nil {
		_ = ans.Body.Close()
	}
	if ans.Outcome != ecosystem.OutcomeServe {
		return ans.Code
	}
	return ans.Digest
}

// TestTagMoves: a tag keeps its first digest while a move waits, a known move writes no second entry, a move back
// ends the wait, and an exemption on the new digest accepts a move at once, with an entry of its own.
func TestTagMoves(t *testing.T) {
	e, a := tagEnv(t, func(s *config.Settings) {
		s.Exemptions = []config.Exemption{{Mirror: "main", Package: "pkg", Version: digestOf(manifestB),
			Owner: "alice", Reason: "r", Expires: testNow.Add(time.Hour)}}
	})
	da, db := digestOf(manifestA), digestOf(manifestB)
	for tag, to := range map[string]string{"held": manifestC, "free": manifestB} {
		pointTag(e, tag, manifestA)
		if got := pullTag(t, e, a, tag); got != da {
			t.Fatalf("%s at first sight: %s", tag, got)
		}
		pointTag(e, tag, to)
	}
	for i := 0; i < 2; i++ {
		if got := pullTag(t, e, a, "held"); got != da {
			t.Errorf("held tag after the move: %s", got)
		}
	}
	if got := pullTag(t, e, a, "free"); got != db {
		t.Errorf("exempt tag after the move: %s", got)
	}
	moves, accepted := 0, 0
	for _, k := range e.kinds() {
		moves += btoi(k == "tag.move tag-moved")
		accepted += btoi(k == "tag.move exemption")
	}
	if moves != 2 || accepted != 1 {
		t.Errorf("%d moves and %d accepted, want 2 and 1: %v", moves, accepted, e.kinds())
	}
	pointTag(e, "held", manifestA)
	pullTag(t, e, a, "held")
	stored, err := e.st.TagDigest(context.Background(), "main", "pkg", "held")
	if err != nil || stored.Served != da || stored.Moved != "" {
		t.Errorf("after the move back: %+v, %v", stored, err)
	}
}

// TestTagFlips: an upstream that points a tag back and forth between two digests writes one entry tag-moved a day,
// while the wait still starts again with every move; a serve by tag names the tag.
func TestTagFlips(t *testing.T) {
	e, a := tagEnv(t, nil)
	da := digestOf(manifestA)
	pointTag(e, "flip", manifestA)
	pullTag(t, e, a, "flip")
	moves := func() int {
		n := 0
		for _, k := range e.kinds() {
			n += btoi(k == "tag.move tag-moved")
		}
		return n
	}
	for i := 0; i < 3; i++ {
		for _, m := range []string{manifestB, manifestA} {
			pointTag(e, "flip", m)
			if got := pullTag(t, e, a, "flip"); got != da {
				t.Fatalf("flip %d: %s", i, got)
			}
		}
	}
	if n := moves(); n != 1 {
		t.Errorf("%d entries tag-moved for one moved digest, want 1", n)
	}
	// A day later, as the stored note says: the feed of the test is read at a fixed time, so the clock stays.
	ctx := context.Background()
	err := e.st.WriteAgreed(ctx, func(w *store.Agreed) error {
		cur, err := w.TagDigest(ctx, "main", "pkg", "flip")
		if err != nil {
			return err
		}
		cur.NotedAt = testNow.Add(-tagNoteWindow)
		return w.PutTagDigest(ctx, cur)
	})
	if err != nil {
		t.Fatal(err)
	}
	pointTag(e, "flip", manifestB)
	pullTag(t, e, a, "flip")
	if n := moves(); n != 2 {
		t.Errorf("%d entries tag-moved after a day, want 2", n)
	}
	serves := 0
	for _, x := range e.entries() {
		if x.Kind == "package.serve" && strings.Contains(string(x.Details), `{"name":"tag","value":"flip"}`) {
			serves++
		}
	}
	if serves != 8 {
		t.Errorf("%d serves name the tag, want 8", serves)
	}
}

// TestTagRefusals: a tag is refused when the adapter names no tags or no single digest, and when the policy denies
// it.
func TestTagRefusals(t *testing.T) {
	e, a := tagEnv(t, func(s *config.Settings) {
		s.Mirrors["main"].Policy.Deny = []config.Rule{{Package: "pkg", Version: "bad", Reason: "r"}}
	})
	pointTag(e, "bad", manifestA)
	pointTag(e, "two", manifestA)
	e.up.set("/tags/pkg/short", upDoc{body: []byte("sha256:abc")})
	if got := pullTag(t, e, a, "bad"); got != "deny-list" {
		t.Errorf("denied tag: %s", got)
	}
	if got := pullTag(t, e, a, "short"); got != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("short digest: %s", got)
	}
	two := &tagAdapter{fakeAdapter: e.adapter, versions: 2}
	if got := pullTag(t, e, two, "two"); got != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("two versions: %s", got)
	}
	e.up.set("/doc/pkg", upDoc{body: []byte("[]")})
	ctx := WithClientAddress(context.Background(), netip.MustParseAddr("127.0.0.1"))
	ans := e.core.Serve(ctx, ecosystem.Pull{Adapter: e.adapter, Mirror: "main", Method: http.MethodGet,
		Path: "meta/pkg", Accept: ecosystem.FormManifest, Token: ecosystem.NewToken(goodToken)})
	if ans.Code != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("an adapter without tags: %+v", ans)
	}
}

// TestFetcherGetLink: GetLink returns the body and one Link header within the bound, and nothing of more.
func TestFetcherGetLink(t *testing.T) {
	for links, want := range map[string]string{
		`</v2/a/tags/list?n=1&last=1>; rel="next"`:    `</v2/a/tags/list?n=1&last=1>; rel="next"`,
		"<a>, <b>\x00<c>":                             "",
		strings.Repeat("a", ecosystem.MaxHeadValue+1): "",
	} {
		f := fetcher{base: &url.URL{Scheme: "https", Host: "up.example", Path: "/"}, doer: doerFunc(
			func(r *http.Request) (*http.Response, error) {
				h := http.Header{"Link": strings.Split(links, "\x00")}
				return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader("x"))}, nil
			})}
		rc, link, err := f.GetLink(context.Background(), "v2/a/tags/list", "application/json")
		if err != nil || link != want {
			t.Errorf("GetLink with %q = %q, %v", links, link, err)
		}
		if rc != nil {
			_ = rc.Close()
		}
	}
	f := fetcher{base: &url.URL{Scheme: "https", Host: "up.example", Path: "/"}}
	if _, _, err := f.GetLink(context.Background(), "ftp://x/", ""); err == nil {
		t.Error("GetLink of an ftp URL passed")
	}
}

// PageQuery passes "n=1" on and refuses any other query.
func (a *tagAdapter) PageQuery(_ ecosystem.Request, rawQuery string) (string, error) {
	if rawQuery != "" && rawQuery != "n=1" {
		return "", ecosystem.Errorf(ecosystem.CodeNotFound, "bad query")
	}
	return rawQuery, nil
}

// TestPageQuery: the query of the URL reaches a Pager, which can refuse it before the upstream is asked.
func TestPageQuery(t *testing.T) {
	e, a := tagEnv(t, nil)
	pointTag(e, "1", manifestA)
	ctx := WithClientAddress(context.Background(), netip.MustParseAddr("127.0.0.1"))
	for query, want := range map[string]string{"n=1": "", "n=2": ecosystem.CodeNotFound} {
		ans := e.core.Serve(ctx, ecosystem.Pull{Adapter: a, Mirror: "main", Method: http.MethodGet,
			Path: "tag/pkg:1", RawQuery: query, Token: ecosystem.NewToken(goodToken)})
		if ans.Body != nil {
			_ = ans.Body.Close()
		}
		if ans.Code != want {
			t.Errorf("query %q: %+v", query, ans)
		}
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// TestTagStoreFails: a tag whose digest cannot be read or written is refused, never served with the digest of the
// upstream.
func TestTagStoreFails(t *testing.T) {
	e, a := tagEnv(t, nil)
	pointTag(e, "1", manifestA)
	if got := pullTag(t, e, a, "1"); got != digestOf(manifestA) {
		t.Fatalf("first sight: %s", got)
	}
	pointTag(e, "1", manifestB)
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	if got := pullTag(t, e, a, "1"); got != codePolicyUnavailable {
		t.Errorf("a closed database: %s", got)
	}
}
