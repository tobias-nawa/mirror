// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// fakeRoutes are the OCI mirrors in force and the default mirror.
type fakeRoutes struct {
	mirrors map[string]bool
	def     string
}

func (f fakeRoutes) IsOCIMirror(name string) bool { return f.mirrors[name] }
func (f fakeRoutes) DefaultOCIMirror() string     { return f.def }

const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// ociCore accepts the token "good" and serves every other request with the digest d.
func ociCore(d string) func(Request) Answer {
	return func(req Request) Answer {
		if req.Token.Reveal() != "good" {
			return Answer{Outcome: OutcomeUnauthenticated}
		}
		if req.Ping {
			return Answer{Outcome: OutcomeServe, Body: io.NopCloser(strings.NewReader("")), Length: 0}
		}
		return Answer{Outcome: OutcomeServe, Body: io.NopCloser(strings.NewReader("data")), Length: 4,
			ContentType: "application/vnd.oci.image.manifest.v1+json", Digest: d}
	}
}

func newOCI(routes OCIRoutes, d string) (http.Handler, *fakeCore) {
	core := &fakeCore{answer: ociCore(d)}
	return New(core, Options{Adapters: []ecosystem.Adapter{&fakeAdapter{typ: "oci"}, &fakeAdapter{typ: "npm"}},
		OCI: routes}), core
}

// basicGood is "token:good" in Basic authentication.
const basicGood = "Basic dG9rZW46Z29vZA=="

// TestOCIPing: /v2/ checks only the token and answers 401 with only a Basic challenge (decision 0079).
func TestOCIPing(t *testing.T) {
	h, core := newOCI(nil, digest)
	for _, c := range []struct {
		target, auth string
		want         int
		core         bool
	}{
		{"/v2/", "", 401, true},
		{"/v2", "", 401, true},
		{"/v2/", "Basic !!", 401, false},
		{"/v2/", "Basic dG9rZW46YmFk", 401, true},
		{"/v2/", basicGood, 200, true},
		{"/v2/", "Bearer good", 200, true},
	} {
		var header []string
		if c.auth != "" {
			header = []string{"Authorization", c.auth}
		}
		before := core.count()
		w := do(h, "GET", c.target, header...)
		hd := w.Result().Header
		if w.Code != c.want || (core.count() > before) != c.core ||
			hd.Get("Docker-Distribution-Api-Version") != "registry/2.0" {
			t.Errorf("%s %q: %d, core %v, headers %v", c.target, c.auth, w.Code, core.count() > before, hd)
		}
		if c.want == 401 && (len(hd.Values("WWW-Authenticate")) != 1 ||
			hd.Get("WWW-Authenticate") != `Basic realm="mirror"` || !strings.Contains(w.Body.String(), `"UNAUTHORIZED"`)) {
			t.Errorf("%s %q: challenge %v, body %s", c.target, c.auth, hd.Values("WWW-Authenticate"), w.Body)
		}
		if c.want == 200 && (w.Body.String() != "{}\n" || !core.last(t).Ping) {
			t.Errorf("%s: body %q", c.target, w.Body)
		}
		checkCommon(t, w)
	}
}

// TestOCIRoute: a mirror name wins, the default mirror takes the whole path, and without one a path without a
// mirror is refused by the adapter (decision 0079).
func TestOCIRoute(t *testing.T) {
	routes := fakeRoutes{mirrors: map[string]bool{"docker-hub": true, "ghcr": true}}
	for _, c := range []struct {
		name, def, target, mirror, path string
	}{
		{"mirror", "", "/v2/docker-hub/library/alpine/manifests/3", "docker-hub", "library/alpine/manifests/3"},
		{"mirror wins over default", "ghcr", "/v2/docker-hub/x/manifests/1", "docker-hub", "x/manifests/1"},
		{"default", "docker-hub", "/v2/library/alpine/manifests/3", "docker-hub", "library/alpine/manifests/3"},
		{"no default", "", "/v2/library/alpine/manifests/3", "", ""},
		{"mirror without a path", "docker-hub", "/v2/ghcr/", "docker-hub", "ghcr/"},
		{"escaped", "docker-hub", "/v2/library/al%70ine/manifests/3", "", ""},
		{"invalid default", "Hub", "/v2/library/alpine/manifests/3", "", ""},
	} {
		routes.def = c.def
		h, core := newOCI(routes, digest)
		w := do(h, "GET", c.target, "Authorization", basicGood)
		if c.mirror == "" {
			if w.Code != 404 || !core.last(t).Ping || !strings.Contains(w.Body.String(), "names no OCI mirror") {
				t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
			}
			// Without a valid token, the answer does not tell that the path names no mirror.
			if w := do(h, "GET", c.target); w.Code != 401 || strings.Contains(w.Body.String(), "OCI mirror") {
				t.Errorf("%s without a token: %d %s", c.name, w.Code, w.Body)
			}
			continue
		}
		req := core.last(t)
		if w.Code != 200 || req.Mirror != c.mirror || req.Path != c.path || req.Adapter.Type() != "oci" {
			t.Errorf("%s: %d, core got %+v", c.name, w.Code, req)
		}
	}
	// Without routes, the first segment is the mirror, and a path with nothing after it is refused.
	h, core := newOCI(nil, digest)
	if w := do(h, "GET", "/v2/any/x/tags/list", "Authorization", basicGood); w.Code != 200 ||
		core.last(t).Mirror != "any" {
		t.Errorf("no routes: %d", w.Code)
	}
	if w := do(h, "GET", "/v2/library", "Authorization", basicGood); w.Code != 404 {
		t.Errorf("no routes, one segment: %d", w.Code)
	}
}

// TestOCIAnswer: a served file names its checked digest, an answer without a valid one names none, an
// unauthenticated pull gets only the Basic challenge, and other methods get 405.
func TestOCIAnswer(t *testing.T) {
	h, _ := newOCI(nil, digest)
	w := do(h, "GET", "/v2/hub/library/alpine/blobs/"+digest, "Authorization", basicGood)
	if w.Code != 200 || w.Result().Header.Get("Docker-Content-Digest") != digest ||
		w.Result().Header.Get("Content-Type") != "application/vnd.oci.image.manifest.v1+json" {
		t.Errorf("serve: %d %v", w.Code, w.Result().Header)
	}
	for _, d := range []string{"", "sha512:00", "sha256:" + strings.Repeat("A", 64), digest + "0"} {
		h, _ := newOCI(nil, d)
		if w := do(h, "HEAD", "/v2/hub/x/manifests/1", "Authorization", basicGood); w.Code != 200 ||
			w.Result().Header.Get("Docker-Content-Digest") != "" {
			t.Errorf("digest %q: %d %v", d, w.Code, w.Result().Header)
		}
	}
	w = do(h, "GET", "/v2/hub/x/manifests/1")
	if w.Code != 401 || w.Result().Header.Values("WWW-Authenticate")[0] != `Basic realm="mirror"` ||
		len(w.Result().Header.Values("WWW-Authenticate")) != 1 {
		t.Errorf("unauthenticated: %d %v", w.Code, w.Result().Header)
	}
	for _, m := range []string{"PUT", "POST", "DELETE", "PATCH"} {
		if w := do(h, m, "/v2/hub/x/blobs/uploads/", "Authorization", basicGood); w.Code != 405 ||
			w.Result().Header.Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: %d", m, w.Code)
		}
	}
	// Without an OCI adapter, /v2/ is no route.
	plain, _ := newFake(nil)
	if w := do(plain, "GET", "/v2/"); w.Code != 404 {
		t.Errorf("/v2/ without OCI: %d", w.Code)
	}
}
