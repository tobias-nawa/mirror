// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// FuzzServe sends a request target and an Authorization header from the client. The core sees only a known type
// and a valid mirror name, both unencoded in the target, the decoded rest of the path, and the query as it was;
// every answer has the headers of the port.
func FuzzServe(f *testing.F) {
	seeds := [][2]string{
		{"/go/main/example.com/m/@v/list", ""},
		{"/go/main/example.com/m/@v/v1.0.0.zip", "Bearer mirror_pull_1_abc"},
		{"/npm/npmjs/left-pad", "Basic dG9rZW46c2VjcmV0"},
		{"/go/Main/x", ""},
		{"/go/-a/x", "Bearer"},
		{"/api/v1/users", ""},
		{"/go/main", "Basic !!"},
		{"/go//", ""},
		{"/livez", ""},
		{"/go/a%2Fb/x", ""},
		{"/go/main/a%2Fb/@v/list?n=5&x=%41", "Bearer x"},
		{"/go%2Fmain/x/y", ""},
		// A bare token, as cargo sends it, built here so that no literal looks like a key.
		{"/go/main/x", "mirror_pull_" + strings.Repeat("0a", 8) + "_" + strings.Repeat("1b", 32)},
		{"/go/main/x", "mirror_api_" + strings.Repeat("0a", 8) + "_x"},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, target, auth string) {
		u, err := url.ParseRequestURI(target)
		if err != nil {
			return
		}
		h, core := newFake(nil)
		r := &http.Request{Method: "GET", URL: u, Header: http.Header{}}
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		switch w.Code {
		case 200, 401, 404:
		default:
			t.Fatalf("status %d", w.Code)
		}
		checkCommon(t, w)
		if core.count() == 0 {
			return
		}
		req := core.last(t)
		typ, mirror, _, ok := splitPath(u.EscapedPath())
		if !ok || !validMirrorName(mirror) || req.Mirror != mirror || req.Adapter.Type() != typ ||
			"/"+typ+"/"+mirror+"/"+req.Path != u.Path || req.RawQuery != u.RawQuery {
			t.Fatalf("core got %+v for target %q", req, target)
		}
		if !req.Token.Empty() && req.Token.String() != "[redacted]" {
			t.Fatalf("token prints %q", req.Token.String())
		}
	})
}

// FuzzOCIRoute: the mirror of a path below /v2/ is a valid mirror name, and it is either the first segment, which
// is an OCI mirror, with the path after it, or the default mirror with the whole path.
func FuzzOCIRoute(f *testing.F) {
	for _, s := range []string{"docker-hub/library/alpine/manifests/3", "library/alpine", "docker-hub/", "x",
		"/", "", "Docker-Hub/x", "ghcr//x", "-a/b"} {
		f.Add(s, "docker-hub")
		f.Add(s, "")
	}
	f.Fuzz(func(t *testing.T, rest, def string) {
		h := &handler{routes: fakeRoutes{mirrors: map[string]bool{"docker-hub": true, "Docker-Hub": true}, def: def}}
		mirror, path, ok := h.ociRoute(rest)
		if !ok {
			return
		}
		switch {
		case !validMirrorName(mirror):
			t.Fatalf("mirror %q", mirror)
		case mirror+"/"+path == rest && path != "":
		case mirror == def && path == rest:
		default:
			t.Fatalf("%q with default %q: %q, %q", rest, def, mirror, path)
		}
	})
}
