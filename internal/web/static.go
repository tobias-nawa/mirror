// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"time"
)

// HTMXSHA256 pins static/htmx.min.js: htmx 2.0.11, dist/htmx.min.js of the npm package htmx.org
// (decision 0074, docs/contribute/licenses.md). A file with another hash stops the start.
const HTMXSHA256 = "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717"

//go:embed static/htmx.min.js static/mirror.css
var staticFiles embed.FS

// StaticPrefix is the path under which a web UI serves the static files.
const StaticPrefix = "/static/"

// staticFile is one static file with its type and its entity tag.
type staticFile struct {
	body        []byte
	ctype, etag string
}

// staticTypes names the type of each static file; a file outside this list is not served.
var staticTypes = map[string]string{
	"htmx.min.js": "text/javascript; charset=utf-8",
	"mirror.css":  "text/css; charset=utf-8",
}

// pins are the hashes the static files must have. A vendored file is pinned; our own stylesheet is not.
var pins = map[string]string{"htmx.min.js": HTMXSHA256}

// Static serves the static files of the web UIs under StaticPrefix.
type Static struct {
	files map[string]staticFile
}

// NewStatic reads the static files and checks each pinned file against its hash.
func NewStatic() (*Static, error) {
	return newStatic(staticFiles, pins)
}

func newStatic(fsys fs.FS, pinned map[string]string) (*Static, error) {
	s := &Static{files: map[string]staticFile{}}
	for name, ctype := range staticTypes {
		body, err := fs.ReadFile(fsys, "static/"+name)
		if err != nil {
			return nil, fmt.Errorf("web: %w", err)
		}
		sum := sha256.Sum256(body)
		got := hex.EncodeToString(sum[:])
		if want, ok := pinned[name]; ok && got != want {
			return nil, fmt.Errorf("web: static/%s has the SHA-256 %s, not the pinned %s", name, got, want)
		}
		s.files[name] = staticFile{body: body, ctype: ctype, etag: `"` + got[:32] + `"`}
	}
	return s, nil
}

// ServeHTTP answers GET and HEAD of StaticPrefix plus a file name. The browser checks its copy with the entity tag
// on every use (no-cache), so a new version of mirror never runs an old script.
func (s *Static) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	SetHeaders(w.Header())
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		Plain(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	name, ok := strings.CutPrefix(r.URL.Path, StaticPrefix)
	f, found := s.files[name]
	if !ok || !found {
		Plain(w, http.StatusNotFound, "not found")
		return
	}
	h := w.Header()
	h.Set("Content-Type", f.ctype)
	h.Set("Cache-Control", "no-cache")
	h.Set("ETag", f.etag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(f.body))
}
