// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// TestHTMXPin checks the vendored htmx file against the hash of decision 0072.
func TestHTMXPin(t *testing.T) {
	body, err := staticFiles.ReadFile("static/htmx.min.js")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); got != HTMXSHA256 {
		t.Errorf("static/htmx.min.js has the SHA-256 %s, want %s", got, HTMXSHA256)
	}
	if !strings.Contains(string(body), `version:"2.0.11"`) {
		t.Error("static/htmx.min.js is not version 2.0.11")
	}
}

func TestNewStaticErrors(t *testing.T) {
	both := fstest.MapFS{"static/htmx.min.js": {Data: []byte("x")}, "static/mirror.css": {Data: []byte("y")}}
	if _, err := newStatic(both, pins); err == nil || !strings.Contains(err.Error(), "not the pinned") {
		t.Errorf("a changed htmx file: %v", err)
	}
	if _, err := newStatic(fstest.MapFS{}, nil); err == nil {
		t.Error("no files: no error")
	}
}

func TestStatic(t *testing.T) {
	s, err := NewStatic()
	if err != nil {
		t.Fatal(err)
	}
	get := func(method, target string, headers ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, nil)
		for i := 0; i+1 < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		checkSecure(t, method+" "+target, w.Header())
		return w
	}
	js := get(http.MethodGet, "/static/htmx.min.js")
	if js.Code != http.StatusOK || js.Header().Get("Content-Type") != "text/javascript; charset=utf-8" ||
		js.Header().Get("Cache-Control") != "no-cache" || js.Body.Len() < 1000 {
		t.Errorf("htmx: %d %v", js.Code, js.Header())
	}
	etag := js.Header().Get("ETag")
	if w := get(http.MethodGet, "/static/htmx.min.js", "If-None-Match", etag); w.Code != http.StatusNotModified {
		t.Errorf("a fresh copy: %d", w.Code)
	}
	if w := get(http.MethodHead, "/static/mirror.css"); w.Code != http.StatusOK ||
		w.Header().Get("Content-Type") != "text/css; charset=utf-8" {
		t.Errorf("HEAD css: %d %v", w.Code, w.Header())
	}
	for _, target := range []string{"/static/other.js", "/static/", "/static/../go.mod", "/other/mirror.css"} {
		if w := get(http.MethodGet, target); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	if w := get(http.MethodPost, "/static/mirror.css"); w.Code != http.StatusMethodNotAllowed ||
		w.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("POST: %d %v", w.Code, w.Header())
	}
}
