// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package apihttp is the HTTP part that the user API and the admin API share: the router with its answers for an
// unknown path, a wrong method, a cross-origin request, and a panic; the writers of JSON and of problem details
// (RFC 9457); and the steps of one call. It imports no package of mirror (decision 0069): the routes, the operations,
// and the table of problem codes stay in internal/userapi, internal/adminapi, and the core.
package apihttp

import (
	"log/slog"
	"net/http"
	"path"
	"runtime/debug"
	"slices"
	"strings"
)

// The problem codes that this package writes itself (docs/use/api-problems.md).
const (
	CodeInvalidRequest   = "invalid-request"
	CodeUnauthenticated  = "unauthenticated"
	CodeCrossOrigin      = "cross-origin"
	CodeNotFound         = "not-found"
	CodeMethodNotAllowed = "method-not-allowed"
	CodeAlreadyExists    = "already-exists"
	CodeJobRunning       = "job-running"
	CodeRateLimited      = "rate-limited"
	CodeInternal         = "internal"
)

// Route is one route of an API: method, ServeMux path pattern, operation id of api/openapi.yaml, and the query
// parameters the operation takes. The contract test compares the routes with the schema.
type Route struct {
	Method    string
	Pattern   string
	Operation string
	Params    []string
	Handler   http.Handler
}

// Problems returns the problem of a code with a detail; the core holds the table of status, title, and type.
type Problems func(code, detail string) Problem

// msgPanic is the whole log line of a panic. The panic value is left out: it can hold a token or a request.
const msgPanic = "api: a request panicked; the panic value is not logged because it can hold a secret"

const msgCrossOrigin = "a browser sent this request from another origin; the API is for scripts, so a page of " +
	"another site cannot call it"

// methods are the methods the API knows; a path that exists for some of them names them in Allow.
var methods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// router answers the routes of one port: a path without a route gets not-found, and a path that exists for other
// methods gets method-not-allowed with Allow, both as problem details.
type router struct {
	mux      *http.ServeMux
	cop      *http.CrossOriginProtection
	problems Problems
	log      *slog.Logger
}

// Handler returns the router of routes. Every answer carries Cache-Control: no-store and X-Content-Type-Options:
// nosniff, and a request that a browser sent from another origin gets cross-origin, also with GET: no route of the
// API is for a page of another site (docs/concepts/08-api.md, "Cross-origin requests").
func Handler(routes []Route, problems Problems, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.Default()
	}
	rt := &router{mux: http.NewServeMux(), problems: problems, log: log}
	for _, r := range routes {
		rt.mux.Handle(r.Method+" "+r.Pattern, r.Handler)
	}
	rt.cop = http.NewCrossOriginProtection()
	rt.cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		WriteProblem(w, problems(CodeCrossOrigin, msgCrossOrigin))
	}))
	inner := rt.cop.Handler(rt)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		inner.ServeHTTP(w, r)
	})
}

func (rt *router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tw := &trackWriter{ResponseWriter: w}
	defer rt.recoverPanic(tw)
	// CrossOriginProtection lets a safe method through; the API refuses a cross-origin GET too. The check runs on a
	// copy whose method is POST, so it applies the same headers and the same rule.
	probe := r.Clone(r.Context())
	probe.Method = http.MethodPost
	if rt.cop.Check(probe) != nil {
		WriteProblem(tw, rt.problems(CodeCrossOrigin, msgCrossOrigin))
		return
	}
	// ServeMux redirects a path that is not clean to the clean one; the API answers with not-found instead, so a
	// client sees a problem and no redirect.
	if r.URL.Path != cleanPath(r.URL.Path) {
		WriteProblem(tw, rt.problems(CodeNotFound, msgNotFound))
		return
	}
	if r.Method != http.MethodHead {
		if _, pattern := rt.mux.Handler(r); pattern != "" {
			rt.mux.ServeHTTP(tw, r)
			return
		}
	}
	if allow := rt.allowed(r); len(allow) > 0 {
		tw.Header().Set("Allow", strings.Join(allow, ", "))
		WriteProblem(tw, rt.problems(CodeMethodNotAllowed, "this path does not take "+safeMethod(r.Method)+
			"; use one of the methods in Allow"))
		return
	}
	WriteProblem(tw, rt.problems(CodeNotFound, msgNotFound))
}

// msgNotFound is the detail of a path without a route.
const msgNotFound = "no route of the API has this path; check the path and the version /api/v1"

// cleanPath returns p as ServeMux cleans it before it matches: rooted, without "//", "." or "..", and with a
// trailing slash kept.
func cleanPath(p string) string {
	if p == "" || p[0] != '/' {
		p = "/" + p
	}
	np := path.Clean(p)
	if p[len(p)-1] == '/' && np != "/" {
		np += "/"
	}
	return np
}

// allowed returns the methods that have a route for the path of r.
func (rt *router) allowed(r *http.Request) []string {
	var out []string
	for _, m := range methods {
		probe := r.Clone(r.Context())
		probe.Method = m
		if _, pattern := rt.mux.Handler(probe); pattern != "" {
			out = append(out, m)
		}
	}
	return out
}

// safeMethod names a method in a detail only when it is one the API knows; any other text of the client stays out.
func safeMethod(m string) string {
	if slices.Contains(methods, m) || m == http.MethodHead || m == http.MethodOptions {
		return m
	}
	return "this method"
}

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

// recoverPanic turns a panic into internal when no status was sent, and into an aborted connection when one was.
func (rt *router) recoverPanic(w *trackWriter) {
	v := recover()
	if v == nil {
		return
	}
	if v == http.ErrAbortHandler {
		panic(v)
	}
	rt.log.Error(msgPanic, "stack", string(debug.Stack()))
	if w.wrote {
		panic(http.ErrAbortHandler)
	}
	WriteProblem(w, rt.problems(CodeInternal, msgInternal))
}
