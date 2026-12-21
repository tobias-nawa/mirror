// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"net/http"
	"strings"
)

// maxForm is the most bytes of the form of a page. The longest form is the acknowledgment of 100 alerts with a note
// of 1,000 bytes; 64 KiB holds it many times over and keeps a request from filling the memory.
const maxForm = 64 << 10

// Require returns next behind the session check of the core.
func (s *Site) Require(next http.Handler) http.Handler { return s.o.Require(next) }

// Render writes the page name after the login with status and data; 0 means 200. The navigation marks the entry of
// the first segment of the path, so a form under /tokens marks Tokens.
func (s *Site) Render(w http.ResponseWriter, r *http.Request, name string, status int, data any) {
	s.render(w, r, Page{Name: name, Status: status, Path: Section(r.URL.Path), Data: data})
}

// Notice writes the page that says why a request changed nothing or shows nothing, with the way back.
func (s *Site) Notice(w http.ResponseWriter, r *http.Request, status int, m Message, back string) {
	s.render(w, r, Page{Name: "notice", Status: status, Path: Section(r.URL.Path),
		Data: Notice{Message: m, Back: back}})
}

// Section returns the first segment of a path: "/tokens" for "/tokens/new", "/" for "/".
func Section(p string) string {
	if len(p) < 2 || p[0] != '/' {
		return "/"
	}
	if i := strings.IndexByte(p[1:], '/'); i >= 0 {
		return p[:i+1]
	}
	return p
}

// ReadForm reads the form of a POST, at most maxForm bytes, and reports whether it could be read. Only the body
// counts: a value in the query of a POST is ignored.
func ReadForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	return r.ParseForm() == nil
}

// SeeOther sends the browser to the page path after a change, so that a reload does not send the form again. path
// is a path of the web UI that the caller built.
func SeeOther(w http.ResponseWriter, path string) {
	h := w.Header()
	SetHeaders(h)
	h.Set("Location", path)
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusSeeOther)
}
