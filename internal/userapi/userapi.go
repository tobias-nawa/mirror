// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package userapi holds the routes of the user API under /api/v1 (docs/concepts/08-api.md). The user port serves
// them, and so does the admin port. A route calls one operation of internal/service/user and holds no logic: the
// operation checks the caller and its scope.
package userapi

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/user"
)

// Core is what the routes call. *user.Ops implements it.
type Core interface {
	Public(ctx context.Context, cred user.Credentials) error
	Authenticate(ctx context.Context, cred user.Credentials) (user.Caller, error)
	Me(ctx context.Context, who user.Caller) (user.Me, error)
	CACertificate(ctx context.Context) ([]byte, error)
}

// Options configure the routes.
type Options struct {
	// Port is the port that serves the routes: the user port or the admin port.
	Port user.Port
	// Logger gets a line with a fixed text when an operation fails with internal. Nil means slog.Default().
	Logger *slog.Logger
}

type api struct {
	core Core
	port user.Port
	log  *slog.Logger
}

// Routes returns the routes of the user API that exist. The operations of api/openapi.yaml that are not built yet
// have no route; the contract test lists them as missing.
func Routes(core Core, opts Options) []Route {
	a := &api{core: core, port: opts.Port, log: opts.Logger}
	if a.log == nil {
		a.log = slog.Default()
	}
	return []Route{
		a.route(http.MethodGet, "/api/v1/me", "getMe", nil, a.me),
		a.public(http.MethodGet, "/api/v1/ca-certificate", "getCaCertificate", nil, a.caCertificate),
	}
}

// call is one request after the checks of its route.
type call struct {
	who user.Caller
	q   user.Query
	r   *http.Request
}

// result is what an operation answers: a status and a body that writeJSON writes, or raw bytes of another type.
type result struct {
	status      int
	body        any
	raw         []byte
	contentType string
}

type operation func(ctx context.Context, c call) (result, error)

// route returns a route that needs an API token.
func (a *api) route(method, pattern, op string, params []string, fn operation) Route {
	return Route{Method: method, Pattern: pattern, Operation: op, Params: params,
		Handler: a.handler(op, params, false, fn)}
}

// public returns a route without a token.
func (a *api) public(method, pattern, op string, params []string, fn operation) Route {
	return Route{Method: method, Pattern: pattern, Operation: op, Params: params,
		Handler: a.handler(op, params, true, fn)}
}

// handler runs the steps of a route: the check of the caller, the query, the operation within its time limit, and
// the answer.
func (a *api) handler(op string, params []string, public bool, fn operation) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cred := user.Credentials{Port: a.port, Authorization: r.Header.Values("Authorization"),
			Cookies: cookieNames(r)}
		var c call
		var err error
		if public {
			err = a.core.Public(r.Context(), cred)
		} else {
			c.who, err = a.core.Authenticate(r.Context(), cred)
		}
		if err != nil {
			a.fail(w, op, err)
			return
		}
		if c.q, err = user.ParseQuery(r.URL.RawQuery, params...); err != nil {
			a.fail(w, op, err)
			return
		}
		c.r = r
		ctx, cancel := context.WithTimeout(r.Context(), user.CallTimeout)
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
		if res.raw != nil {
			w.Header().Set("Content-Type", res.contentType)
			w.WriteHeader(res.status)
			_, _ = w.Write(res.raw)
			return
		}
		writeJSON(w, res.status, res.body)
	})
}

// fail writes the problem of err. An internal problem is logged with the operation id, a fixed text; the cause is
// logged by the core, and nothing of the request reaches the log.
func (a *api) fail(w http.ResponseWriter, op string, err error) {
	p := user.AsProblem(err)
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

func (a *api) me(ctx context.Context, c call) (result, error) {
	m, err := a.core.Me(ctx, c.who)
	if err != nil {
		return result{}, err
	}
	return result{status: http.StatusOK, body: meDTO{Token: tokenOf(m.Token), Role: m.Role}}, nil
}

func (a *api) caCertificate(ctx context.Context, _ call) (result, error) {
	pem, err := a.core.CACertificate(ctx)
	if err != nil {
		return result{}, err
	}
	// RFC 8555, section 9.1.
	return result{status: http.StatusOK, raw: pem, contentType: "application/pem-certificate-chain"}, nil
}

// meDTO is the schema Me.
type meDTO struct {
	Token tokenDTO `json:"token"`
	Role  string   `json:"role,omitempty"`
}

// tokenDTO is the schema Token: never the value of the token or the hash of its secret.
type tokenDTO struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Kind        string      `json:"kind"`
	Owner       *userRefDTO `json:"owner,omitempty"`
	Scopes      []string    `json:"scopes"`
	Mirrors     []string    `json:"mirrors,omitempty"`
	CreatedBy   string      `json:"created_by"`
	CreatedAt   string      `json:"created_at"`
	ExpiresAt   string      `json:"expires_at"`
	RevokedAt   string      `json:"revoked_at,omitempty"`
	RotatedFrom string      `json:"rotated_from,omitempty"`
	ReplacedBy  string      `json:"replaced_by,omitempty"`
	GraceUntil  string      `json:"grace_until,omitempty"`
	State       string      `json:"state"`
}

type userRefDTO struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func tokenOf(t user.TokenView) tokenDTO {
	d := tokenDTO{ID: t.ID, Name: t.Name, Kind: t.Kind, Scopes: t.Scopes, Mirrors: t.Mirrors,
		CreatedBy: t.CreatedBy, CreatedAt: timeText(t.CreatedAt), ExpiresAt: timeText(t.ExpiresAt),
		RevokedAt: timeText(t.RevokedAt), RotatedFrom: t.RotatedFrom, ReplacedBy: t.ReplacedBy,
		GraceUntil: timeText(t.GraceUntil), State: t.State}
	if d.Scopes == nil {
		d.Scopes = []string{}
	}
	if t.Owner != nil {
		d.Owner = &userRefDTO{ID: t.Owner.ID, Name: t.Owner.Name}
	}
	return d
}

// timeText writes t in RFC 3339 in UTC with Z, or "" for the zero time, which omitempty leaves out.
func timeText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
