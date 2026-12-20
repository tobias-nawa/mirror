// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// Route is one route of the API: method, ServeMux path pattern, operation id of api/openapi.yaml, and the query
// parameters the operation takes. The contract test compares the routes with the schema.
type Route struct {
	Method    string
	Pattern   string
	Operation string
	Params    []string
	Handler   http.Handler
}

// msgPanic is the whole log line of a panic. The panic value is left out: it can hold a token or a request.
const msgPanic = "api: a request panicked; the panic value is not logged because it can hold a secret"

// methods are the methods the API knows; a path that exists for some of them names them in Allow.
var methods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// router answers the routes of one port: a path without a route gets not-found, and a path that exists for other
// methods gets method-not-allowed with Allow, both as problem details.
type router struct {
	mux *http.ServeMux
	cop *http.CrossOriginProtection
	log *slog.Logger
}

// Handler returns the router of routes under /api/. Every answer carries Cache-Control: no-store and
// X-Content-Type-Options: nosniff, and a request that a browser sent from another origin gets cross-origin, also
// with GET: no route of the API is for a page of another site (docs/concepts/08-api.md, "Cross-origin requests").
func Handler(routes []Route, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.Default()
	}
	rt := &router{mux: http.NewServeMux(), log: log}
	for _, r := range routes {
		rt.mux.Handle(r.Method+" "+r.Pattern, r.Handler)
	}
	rt.cop = http.NewCrossOriginProtection()
	rt.cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeProblem(w, admin.NewProblem(admin.ProblemCrossOrigin, "a browser sent this request from another origin; the "+
			"API is for scripts, so a page of another site cannot call it"))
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
		writeProblem(tw, admin.NewProblem(admin.ProblemCrossOrigin, "a browser sent this request from another origin; the "+
			"API is for scripts, so a page of another site cannot call it"))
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
		writeProblem(tw, admin.NewProblem(admin.ProblemMethodNotAllowed, "this path does not take "+safeMethod(r.Method)+
			"; use one of the methods in Allow"))
		return
	}
	writeProblem(tw, admin.NewProblem(admin.ProblemNotFound, "no route of the API has this path; check the path and the "+
		"version /api/v1"))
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
	writeProblem(w, admin.AsProblem(nil))
}

// problemBody is the JSON form of a problem (RFC 9457) with the extension members of docs/concepts/08-api.md.
type problemBody struct {
	Type     string          `json:"type"`
	Status   int             `json:"status"`
	Title    string          `json:"title"`
	Detail   string          `json:"detail"`
	Code     string          `json:"code"`
	Errors   []fieldErrorDTO `json:"errors,omitempty"`
	Existing string          `json:"existing,omitempty"`
}

type fieldErrorDTO struct {
	Pointer string `json:"pointer"`
	Message string `json:"message"`
}

// writeProblem writes p as application/problem+json, with WWW-Authenticate on unauthenticated and Retry-After on
// rate-limited.
func writeProblem(w http.ResponseWriter, p *admin.Problem) {
	p = admin.AsProblem(p)
	h := w.Header()
	switch p.Code {
	case admin.ProblemUnauthenticated:
		// RFC 6750, section 3.
		h.Set("WWW-Authenticate", `Bearer realm="mirror"`)
	case admin.ProblemRateLimited:
		h.Set("Retry-After", strconv.Itoa(max(p.RetryAfter, 1)))
	}
	body := problemBody{Type: p.Type(), Status: p.Status(), Title: p.Title(), Detail: p.Detail, Code: p.Code}
	if p.Code == admin.ProblemInvalidRequest {
		for _, e := range p.FieldErrors() {
			body.Errors = append(body.Errors, fieldErrorDTO(e))
		}
	}
	if p.Code == admin.ProblemAlreadyExists || p.Code == admin.ProblemJobRunning {
		body.Existing = p.Existing
	}
	writeBody(w, p.Status(), "application/problem+json", body)
}

// writeJSON writes v as application/json with status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	writeBody(w, status, "application/json", v)
}

func writeBody(w http.ResponseWriter, status int, contentType string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		// Every answer is a struct of strings, numbers, and lists; Marshal fails only on a bug.
		status, contentType = http.StatusInternalServerError, "application/problem+json"
		b = []byte(`{"type":"https://github.com/tobias-nawa/mirror/blob/main/docs/use/api-problems.md#internal",` +
			`"status":500,"title":"Internal error","detail":"mirror could not write the answer","code":"internal"}`)
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}
