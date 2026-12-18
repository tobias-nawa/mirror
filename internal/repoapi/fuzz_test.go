// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// FuzzServe sends a decoded path and an Authorization header from the client. The core sees only a known type, a
// valid mirror name, and the rest of the path as it was; every answer has the headers of the port.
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
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, path, auth string) {
		h, core := newFake(nil)
		r := &http.Request{Method: "GET", URL: &url.URL{Path: path}, Header: http.Header{}}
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
		typ, mirror, rest, ok := splitPath(path)
		if !ok || !validMirrorName(mirror) || req.Mirror != mirror || req.Path != rest ||
			req.Adapter.Type() != typ {
			t.Fatalf("core got %+v for path %q", req, path)
		}
		if !req.Token.Empty() && req.Token.String() != redacted {
			t.Fatalf("token prints %q", req.Token.String())
		}
	})
}
