// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package repoapi holds the routes of the repository port and the interface through which they reach the core
// (docs/concepts/06-architecture.md, "Three servers in one binary"). It imports only ecosystem: no operation of a
// user or an admin, no token check, and no database call is linked into the repository port.
//
// The only routes are GET and HEAD on /<type>/<mirror>/<rest>, one <type> per adapter. /livez and /readyz are
// answered by internal/server before a request reaches this handler (decision 0040).
package repoapi

import (
	"context"
	"io"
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

// Request is a package request as the client sent it. Nothing in it is checked except the mirror name syntax and
// the method.
type Request struct {
	// Adapter is the adapter of the package type in the first path segment.
	Adapter ecosystem.Adapter
	// Mirror is the second path segment. It matches the syntax of a mirror name; whether the mirror exists is
	// for the core to check.
	Mirror string
	// Method is GET or HEAD.
	Method string
	// Path is the decoded URL path after /<type>/<mirror>/, unparsed: the core hands it to Adapter.Parse.
	Path string
	// RawQuery is the query of the URL without the "?", undecoded and unparsed. The core decides what to do with
	// it; the adapter interface has no argument for it yet, so no adapter sees it.
	RawQuery string
	// Accept is the Accept header, with several header lines joined by ", " (RFC 9110, section 5.3).
	Accept string
	// Token is the credential from the Authorization header, unchecked. It is empty when the client sent none.
	Token Token
}

// Outcome says how repoapi writes an Answer.
type Outcome int

// The outcomes of a request. The zero value is not an outcome, so an Answer the core did not fill is answered
// with 500.
const (
	// OutcomeServe sends Body.
	OutcomeServe Outcome = iota + 1
	// OutcomeRefuse sends the reply of Adapter.Refuse for Code and Message.
	OutcomeRefuse
	// OutcomeUnauthenticated sends 401: the request has no token, or a token that is not valid.
	OutcomeUnauthenticated
	// OutcomeDenied sends 403: the token may not pull from this mirror.
	OutcomeDenied
)

// Answer is the answer of the core to one Request.
type Answer struct {
	Outcome Outcome

	// Body is the stream for OutcomeServe. repoapi closes it. It may be nil for a HEAD request.
	Body io.ReadCloser
	// ContentType of Body, as the adapter names it. Empty means application/octet-stream.
	ContentType string
	// Length is the size of Body in bytes, or -1 when the core does not know it. A body of another size ends the
	// connection, so that a client never takes a cut file for a whole one.
	Length int64

	// Parsed is the request that Adapter.Parse returned, for OutcomeRefuse; the zero value when the core did not
	// parse the path.
	Parsed ecosystem.Request
	// Code is a reason code or an error code of docs/concepts/04-policy-model.md, for OutcomeRefuse.
	Code string
	// Message is the text for the user, for OutcomeRefuse. It holds no secret and no text of an upstream.
	Message string
}

// Options configure the handler.
type Options struct {
	// Adapters are the package types the port serves, one each. Type() of each is a path segment of lower-case
	// ASCII letters and digits.
	Adapters []ecosystem.Adapter
	// Logger gets one line with the stack when a request panics. Nil means slog.Default().
	Logger *slog.Logger
}

// handler routes the requests of the repository port.
type handler struct {
	core     Core
	adapters map[string]ecosystem.Adapter
	log      *slog.Logger
}

// New returns the handler of the repository port. It panics when core is nil or an adapter is nil, has a type
// that is not a valid path segment, or has the type of another adapter: cmd/mirror must not start with such a
// set.
func New(core Core, opts Options) http.Handler {
	if core == nil {
		panic("repoapi: the core is nil")
	}
	h := &handler{core: core, adapters: make(map[string]ecosystem.Adapter, len(opts.Adapters)), log: opts.Logger}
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
	typ, mirror, _, ok := splitPath(r.URL.EscapedPath())
	if !ok {
		writeText(w, r, http.StatusNotFound, msgNotFound)
		return
	}
	adapter, ok := h.adapters[typ]
	if !ok {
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
