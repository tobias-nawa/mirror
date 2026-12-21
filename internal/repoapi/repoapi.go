// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package repoapi holds the routes of the repository port and the interface through which they reach the core
// (docs/concepts/06-architecture.md, "Three servers in one binary"). It imports only ecosystem: no operation of a
// user or an admin, no token check, and no database call is linked into the repository port.
//
// The only routes are GET and HEAD on /<type>/<mirror>/<rest>, one <type> per adapter, and for the adapter of the
// type oci the routes below /v2/ (decision 0079). /livez and /readyz are answered by internal/server before a
// request reaches this handler (decision 0040).
package repoapi

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Core is the one function through which the repository port reaches the core. The core in internal/service
// implements it.
type Core interface {
	// Serve answers one package request. It runs every step of "One package request" in
	// docs/concepts/06-architecture.md: it checks the token before anything else, checks that the mirror exists
	// and has the type of req.Adapter (not-found otherwise), and only then calls req.Adapter.Parse. The answer
	// is final: repoapi writes it and calls nothing else.
	Serve(ctx context.Context, req Request) Answer
}

// Request, Answer, and Outcome live in ecosystem, so that the core implements Core without importing repoapi
// (docs/concepts/06-architecture.md, "Layer rules").
type (
	Request = ecosystem.Pull
	Answer  = ecosystem.Answer
	Outcome = ecosystem.Outcome
)

// The outcomes of a request.
const (
	OutcomeServe           = ecosystem.OutcomeServe
	OutcomeRefuse          = ecosystem.OutcomeRefuse
	OutcomeUnauthenticated = ecosystem.OutcomeUnauthenticated
	OutcomeDenied          = ecosystem.OutcomeDenied
)

// Options configure the handler.
type Options struct {
	// Adapters are the package types the port serves, one each. Type() of each is a path segment of lower-case
	// ASCII letters and digits.
	Adapters []ecosystem.Adapter
	// Logger gets one line with the stack when a request panics. Nil means slog.Default().
	Logger *slog.Logger
	// OCI names the mirror of a path below /v2/. Nil: the first segment is the mirror.
	OCI OCIRoutes
}

// handler routes the requests of the repository port.
type handler struct {
	core     Core
	adapters map[string]ecosystem.Adapter
	log      *slog.Logger
	// oci is the adapter of the type oci, nil without one; routes names its mirrors.
	oci    ecosystem.Adapter
	routes OCIRoutes
}

// New returns the handler of the repository port. It panics when core is nil or an adapter is nil, has a type
// that is not a valid path segment, or has the type of another adapter: cmd/mirror must not start with such a
// set.
func New(core Core, opts Options) http.Handler {
	if core == nil {
		panic("repoapi: the core is nil")
	}
	h := &handler{core: core, adapters: make(map[string]ecosystem.Adapter, len(opts.Adapters)), log: opts.Logger,
		routes: opts.OCI}
	if h.log == nil {
		h.log = slog.Default()
	}
	for _, a := range opts.Adapters {
		if a == nil {
			panic("repoapi: an adapter is nil")
		}
		typ := a.Type()
		if !validType(typ) {
			panic("repoapi: adapter type " + typ + " is not lower-case ASCII letters and digits")
		}
		if _, dup := h.adapters[typ]; dup {
			panic("repoapi: two adapters have the type " + typ)
		}
		h.adapters[typ] = a
	}
	h.oci = h.adapters[ociType]
	return h
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tw := &trackWriter{ResponseWriter: w}
	defer h.recoverPanic(tw, r)
	h.serve(tw, r)
}

// serve routes one request. Type and mirror come from the escaped path, so that an encoded slash cannot move the
// border between them and the rest; a "%" in either is refused, as no type and no mirror name has one.
func (h *handler) serve(w http.ResponseWriter, r *http.Request) {
	escaped := r.URL.EscapedPath()
	if h.oci != nil && isOCIPath(escaped) {
		h.serveOCI(w, r, escaped)
		return
	}
	typ, mirror, _, ok := splitPath(escaped)
	if !ok {
		writeText(w, r, http.StatusNotFound, msgNotFound)
		return
	}
	adapter, ok := h.adapters[typ]
	if !ok || typ == ociType {
		writeText(w, r, http.StatusNotFound, msgNotFound)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeText(w, r, http.StatusMethodNotAllowed, msgMethod)
		return
	}
	// Type and mirror hold no "%", so the decoded path starts with the same bytes, and the rest after them is
	// the decoded rest.
	rest, ok := strings.CutPrefix(r.URL.Path, "/"+typ+"/"+mirror+"/")
	if !validMirrorName(mirror) || !ok {
		const code = ecosystem.CodeNotFound
		writeReply(w, r, adapter.Refuse(ecosystem.Request{}, code, msgMirrorName), code)
		return
	}
	token, ok := tokenFrom(r.Header)
	if !ok {
		writeUnauthenticated(w, r)
		return
	}
	req := Request{
		Adapter:  adapter,
		Mirror:   mirror,
		Method:   r.Method,
		Path:     rest,
		RawQuery: r.URL.RawQuery,
		Accept:   joinValues(r.Header.Values("Accept")),
		Token:    token,
	}
	h.write(w, r, req, h.core.Serve(r.Context(), req))
}
