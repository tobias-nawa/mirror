// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/oci"
)

// ociWorld is a registry whose documents the tests write themselves: a tag needs the headers of a registry.
type ociWorld struct{}

func (ociWorld) adapter(*fakeUpstream) ecosystem.Adapter  { return oci.New() }
func (ociWorld) publish(*fakeUpstream, string, []release) {}
func (ociWorld) pkg(short string) string                  { return short }
func (ociWorld) version(v string) string                  { return v }
func (ociWorld) content(string, string, string) []byte    { return nil }
func (ociWorld) meta(string) string                       { return "" }
func (ociWorld) file(string, string) string               { return "" }
func (ociWorld) source(string, string) string             { return "" }
func (u *fakeUpstream) setAnswer(path string, a upAnswer) {
	u.mu.Lock()
	u.docs[path] = a
	u.mu.Unlock()
}
func ociManifest(seed string) []byte { return []byte(manifestHead + `"seed":"` + seed + `"}`) }
func ociDigest(b []byte) string      { return "sha256:" + sha256Hex(b) }
func newOCI(t *testing.T, configure func(*config.Settings)) *e2e {
	return newE2E(t, "oci", ociWorld{}, configure)
}

const (
	repo         = "library/alpine"
	manifestHead = `{"schemaVersion":2,"mediaType":"` + oci.MediaOCIManifest + `",`
	cooldown     = 3 * 24 * time.Hour
)

// pushTag points tag at the manifest m on the fake upstream, with the headers a registry sends.
func pushTag(u *fakeUpstream, tag string, m []byte) {
	h := http.Header{"Docker-Content-Digest": {ociDigest(m)}, "Content-Type": {oci.MediaOCIManifest}}
	u.setAnswer("/v2/"+repo+"/manifests/"+tag, upAnswer{body: m, header: h})
	u.setAnswer("/v2/"+repo+"/manifests/"+ociDigest(m), upAnswer{body: m, header: h})
}

// pull sends a GET for path below /v2/main/ and returns the status, the headers, and the body.
func pull(t *testing.T, e *e2e, path string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.port.URL+"/v2/main/"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("ci", e.token)
	resp, err := e.port.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(b)
}

// wantTag checks that tag answers with the manifest m, its digest, and its media type.
func wantTag(t *testing.T, e *e2e, tag string, m []byte) {
	t.Helper()
	status, h, body := pull(t, e, repo+"/manifests/"+tag)
	if status != http.StatusOK || body != string(m) || h.Get("Docker-Content-Digest") != ociDigest(m) ||
		h.Get("Content-Type") != oci.MediaOCIManifest {
		t.Fatalf("tag %s: %d %v %q, want the manifest %s", tag, status, h, body, ociDigest(m))
	}
}

// TestOCITagMove: a tag serves the digest it pointed to when mirror first saw it; a move waits for the cooldown,
// counted from the first sight of the new digest, and writes tag.move; a pull by digest is never delayed.
func TestOCITagMove(t *testing.T) {
	e := newOCI(t, nil)
	a, b := ociManifest("a"), ociManifest("b")
	pushTag(e.up, "3", a)
	wantTag(t, e, "3", a)
	if e.up.count("HEAD /v2/"+repo+"/manifests/3") != 1 || e.up.count("/v2/"+repo+"/manifests/3") != 0 {
		t.Error("the digest of the tag was not read with one HEAD request")
	}
	pushTag(e.up, "3", b)
	wantTag(t, e, "3", a)
	if !e.auditHas(audit.TagMove, "tag-moved", repo) {
		t.Error("no tag.move entry")
	}
	wantTag(t, e, ociDigest(b), b)
	e.later.Store(int64(cooldown - time.Minute))
	wantTag(t, e, "3", a)
	e.later.Store(int64(cooldown))
	wantTag(t, e, "3", b)
	// The tag moves back: the wait starts again from this sight.
	pushTag(e.up, "3", a)
	wantTag(t, e, "3", b)
	e.later.Store(int64(2 * cooldown))
	wantTag(t, e, "3", a)
}

// TestOCITagPolicy: an exemption on the new digest accepts a move to it at once, never a later move to other
// content, and a deny entry on the tag blocks it.
func TestOCITagPolicy(t *testing.T) {
	e := newOCI(t, func(s *config.Settings) {
		s.Exemptions = []config.Exemption{{Mirror: "main", Package: repo, Version: ociDigest(ociManifest("b")),
			Owner: "alice", Reason: "the fix of the base image", Expires: e2eNow.Add(24 * time.Hour)}}
		s.Mirrors["main"].Policy.Deny = []config.Rule{{Package: repo, Version: "edge", Reason: "unstable"}}
	})
	a, b := ociManifest("a"), ociManifest("b")
	pushTag(e.up, "3", a)
	wantTag(t, e, "3", a)
	pushTag(e.up, "3", b)
	wantTag(t, e, "3", b)
	c := ociManifest("c")
	pushTag(e.up, "3", c)
	wantTag(t, e, "3", b)
	pushTag(e.up, "edge", a)
	if status, _, body := pull(t, e, repo+"/manifests/edge"); status != http.StatusForbidden ||
		!containsAll(body, "DENIED", "deny-list") {
		t.Errorf("a denied tag: %d %s", status, body)
	}
}

// TestOCIRoutes: a blob by digest, a tag list with its next page, and the refusals of the routes.
func TestOCIRoutes(t *testing.T) {
	e := newOCI(t, nil)
	layer := []byte("layer bytes")
	e.up.set("/v2/"+repo+"/blobs/"+ociDigest(layer), layer, time.Time{})
	status, h, body := pull(t, e, repo+"/blobs/"+ociDigest(layer))
	if status != http.StatusOK || body != string(layer) || h.Get("Docker-Content-Digest") != ociDigest(layer) ||
		h.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("blob: %d %v %q", status, h, body)
	}
	list := `{"name":"` + repo + `","tags":["1","2"]}`
	e.up.setAnswer("/v2/"+repo+"/tags/list", upAnswer{body: []byte(list), header: http.Header{
		"Link": {`<https://registry.example/v2/` + repo + `/tags/list?last=2&n=2>; rel="next"`}}})
	status, h, body = pull(t, e, repo+"/tags/list?n=2")
	if status != http.StatusOK || body != list ||
		h.Get("Link") != `</v2/main/`+repo+`/tags/list?n=2&last=2>; rel="next"` {
		t.Errorf("tag list: %d %v %q", status, h, body)
	}
	for path, code := range map[string]string{
		repo + "/tags/list?n=0":               "NAME_UNKNOWN",
		repo + "/tags/list?x=1":               "NAME_UNKNOWN",
		repo + "/manifests/" + ociDigest(nil): "MANIFEST_UNKNOWN",
		repo + "/blobs/sha256:00":             "NAME_UNKNOWN",
	} {
		if status, _, body := pull(t, e, path); status != http.StatusNotFound || !containsAll(body, code) {
			t.Errorf("%s: %d %s", path, status, body)
		}
	}
}

// containsAll reports whether s holds every part.
func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}

// TestOCITagWaits: a second move during the wait starts it again, a package level sets the cooldown of its
// repository, and dry run serves a move at once.
func TestOCITagWaits(t *testing.T) {
	e := newOCI(t, nil)
	a, b, c := ociManifest("a"), ociManifest("b"), ociManifest("c")
	pushTag(e.up, "3", a)
	wantTag(t, e, "3", a)
	pushTag(e.up, "3", b)
	wantTag(t, e, "3", a)
	e.later.Store(int64(2 * 24 * time.Hour))
	pushTag(e.up, "3", c)
	wantTag(t, e, "3", a)
	e.later.Store(int64(cooldown + time.Hour))
	wantTag(t, e, "3", a)
	e.later.Store(int64(2*24*time.Hour + cooldown))
	wantTag(t, e, "3", c)

	day := 24 * time.Hour
	week := newOCI(t, func(s *config.Settings) {
		s.Mirrors["main"].Packages = map[string]*config.Policy{repo: {Cooldown: &cooldownWeek}}
	})
	pushTag(week.up, "3", a)
	wantTag(t, week, "3", a)
	pushTag(week.up, "3", b)
	wantTag(t, week, "3", a)
	week.later.Store(int64(cooldown))
	wantTag(t, week, "3", a)
	week.later.Store(int64(7 * day))
	wantTag(t, week, "3", b)

	dry := newOCI(t, func(s *config.Settings) {
		on, until := true, config.DryRunEnd{Time: e2eNow.Add(24 * time.Hour)}
		s.Mirrors["main"].Policy.DryRun, s.Mirrors["main"].Policy.DryRunUntil = &on, &until
	})
	pushTag(dry.up, "3", a)
	wantTag(t, dry, "3", a)
	pushTag(dry.up, "3", b)
	wantTag(t, dry, "3", b)
	if !dry.auditHas(audit.TagMove, "dry-run", repo) {
		t.Error("no tag.move entry for the move served under dry run")
	}
}

var cooldownWeek = 7 * 24 * time.Hour
