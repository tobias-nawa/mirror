// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"net/http"
	"runtime/debug"
)

// msgPanic is the whole log line of a panic. The panic value is left out: it can hold a token or a request.
const msgPanic = "repoapi: a request panicked; the panic value is not logged because it can hold a secret"

// trackWriter records whether the status line was written.
type trackWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *trackWriter) WriteHeader(status int) {
	w.wrote = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *trackWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

// Unwrap gives http.ResponseController the writer of the server.
func (w *trackWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// recoverPanic turns a panic into 500 when no status was sent, and into an aborted connection when one was.
// net/http would log the panic value itself, so every panic but http.ErrAbortHandler ends here.
func (h *handler) recoverPanic(w *trackWriter, r *http.Request) {
	v := recover()
	if v == nil {
		return
	}
	if v == http.ErrAbortHandler {
		panic(v)
	}
	h.log.Error(msgPanic, "stack", string(debug.Stack()))
	if w.wrote {
		panic(http.ErrAbortHandler)
	}
	writeText(w, r, http.StatusInternalServerError, msgInternal)
}
