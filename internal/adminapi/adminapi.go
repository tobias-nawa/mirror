// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package adminapi holds the routes of the admin API under /api/v1, the status endpoint with the active alerts
// included (docs/concepts/08-api.md). Only the admin port serves them. A route calls one operation of
// internal/service/admin and holds no logic: the operation checks the caller and its scope.
package adminapi

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// Core is what the routes call. *admin.Ops implements it.
type Core interface {
	Authenticate(ctx context.Context, cred admin.Credentials) (admin.Caller, error)
	Status(ctx context.Context, who admin.Caller) (admin.Status, error)
}

// Options configure the routes.
type Options struct {
	// Logger gets a line with a fixed text when an operation fails with internal. Nil means slog.Default().
	Logger *slog.Logger
}

type api struct {
	core Core
	log  *slog.Logger
}

// Routes returns the routes of the admin API that exist. The operations of api/openapi.yaml that are not built yet
// have no route; the contract test lists them as missing.
func Routes(core Core, opts Options) []Route {
	a := &api{core: core, log: opts.Logger}
	if a.log == nil {
		a.log = slog.Default()
	}
	return []Route{
		a.route(http.MethodGet, "/api/v1/status", "getStatus", nil, a.status),
	}
}

// call is one request after the checks of its route.
type call struct {
	who admin.Caller
	q   admin.Query
	r   *http.Request
}

// result is what an operation answers: a status and a body that writeJSON writes.
type result struct {
	status int
	body   any
}

type operation func(ctx context.Context, c call) (result, error)

// route returns a route that needs an API token.
func (a *api) route(method, pattern, op string, params []string, fn operation) Route {
	return Route{Method: method, Pattern: pattern, Operation: op, Params: params, Handler: a.handler(op, params, fn)}
}

// handler runs the steps of a route: the check of the caller, the query, the operation within its time limit, and
// the answer.
func (a *api) handler(op string, params []string, fn operation) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cred := admin.Credentials{Port: admin.AdminPort, Authorization: r.Header.Values("Authorization"),
			Cookies: cookieNames(r)}
		var c call
		var err error
		if c.who, err = a.core.Authenticate(r.Context(), cred); err != nil {
			a.fail(w, op, err)
			return
		}
		if c.q, err = admin.ParseQuery(r.URL.RawQuery, params...); err != nil {
			a.fail(w, op, err)
			return
		}
		c.r = r
		ctx, cancel := context.WithTimeout(r.Context(), admin.CallTimeout)
		defer cancel()
		res, err := fn(ctx, c)
		if err != nil {
			if r.Context().Err() != nil {
				// The client went away; nobody reads an answer.
				return
			}
			a.fail(w, op, err)
			return
		}
		writeJSON(w, res.status, res.body)
	})
}

// fail writes the problem of err. An internal problem is logged with the operation id, a fixed text; the cause is
// logged by the core, and nothing of the request reaches the log.
func (a *api) fail(w http.ResponseWriter, op string, err error) {
	p := admin.AsProblem(err)
	if p.Status() == http.StatusInternalServerError {
		a.log.Error("an API operation failed", "operation", op)
	}
	writeProblem(w, p)
}

// cookieNames returns the names of the cookies of r; their values are never read.
func cookieNames(r *http.Request) []string {
	var out []string
	for _, c := range r.Cookies() {
		out = append(out, c.Name)
	}
	return out
}

// timeText writes t in RFC 3339 in UTC with Z, or "" for the zero time, which omitempty leaves out.
func timeText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (a *api) status(ctx context.Context, c call) (result, error) {
	s, err := a.core.Status(ctx, c.who)
	if err != nil {
		return result{}, err
	}
	d := statusDTO{Node: s.Node, MirrorVersion: s.Version, Time: timeText(s.Time), Ready: s.Ready,
		Checks: []checkDTO{}, Alerts: []struct{}{}, Truncated: s.Truncated}
	for _, ch := range s.Checks {
		d.Checks = append(d.Checks, checkDTO{Name: ch.Name, State: ch.State, Since: timeText(ch.Since),
			Message: ch.Message})
	}
	return result{status: http.StatusOK, body: d}, nil
}

// statusDTO is the schema Status.
type statusDTO struct {
	Node          string     `json:"node"`
	MirrorVersion string     `json:"mirror_version"`
	Time          string     `json:"time"`
	Ready         bool       `json:"ready"`
	Checks        []checkDTO `json:"checks"`
	// Alerts stays empty until the alert state of docs/concepts/12-alerts-and-metrics.md exists.
	Alerts    []struct{} `json:"alerts"`
	Truncated bool       `json:"truncated"`
}

// checkDTO is the schema Check.
type checkDTO struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Since   string `json:"since"`
	Message string `json:"message,omitempty"`
}
