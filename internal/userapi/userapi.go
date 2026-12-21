// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package userapi holds the routes of the user API under /api/v1 (docs/concepts/08-api.md). The user port serves
// them, and so does the admin port. A route calls one operation of internal/service/user and holds no logic: the
// operation checks the caller and its scope.
package userapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// Core is what the routes call. *user.Ops implements it.
type Core interface {
	Public(ctx context.Context, cred user.Credentials) error
	Authenticate(ctx context.Context, cred user.Credentials) (user.Caller, error)
	Me(ctx context.Context, who user.Caller) (user.Me, error)
	CACertificate(ctx context.Context) ([]byte, error)
	ListMyRequests(ctx context.Context, who user.Caller, q user.Query) (user.RequestPage, error)
	AskForExemption(ctx context.Context, who user.Caller, body func(*user.AskRequest) error) (user.RequestView,
		error)
	GetMyRequest(ctx context.Context, who user.Caller, id string) (user.RequestView, error)
	WithdrawMyRequest(ctx context.Context, who user.Caller, id string, ifMatch []string) (user.RequestView, error)
	ListPackages(ctx context.Context, who user.Caller, mirror string, q user.Query) (user.PackagePage, error)
	GetPackage(ctx context.Context, who user.Caller, mirror string, q user.Query) (user.PackageView, error)
	ListVersions(ctx context.Context, who user.Caller, mirror string, q user.Query) (user.VersionPage, error)
	GetVersion(ctx context.Context, who user.Caller, mirror string, q user.Query) (user.VersionDetail, error)
	CheckVersions(ctx context.Context, who user.Caller, mirror string, body func(*[]user.VersionRef) error) (
		[]user.VersionCheck, error)
	ListMirrors(ctx context.Context, who user.Caller, q user.Query) (user.MirrorPage, error)
	GetMirror(ctx context.Context, who user.Caller, name string) (user.MirrorView, error)
	ClientSetup(ctx context.Context, who user.Caller, name string) (user.ClientSetup, error)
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
func Routes(core Core, opts Options) []apihttp.Route {
	a := &api{core: core, port: opts.Port, log: opts.Logger}
	if a.log == nil {
		a.log = slog.Default()
	}
	routes := []apihttp.Route{
		a.route(http.MethodGet, "/api/v1/me", "getMe", nil, a.me),
		a.public(http.MethodGet, "/api/v1/ca-certificate", "getCaCertificate", nil, a.caCertificate),
		a.route(http.MethodGet, myRequests, "listMyExemptionRequests", user.MyRequestParams, a.listMyRequests),
		a.route(http.MethodPost, myRequests, "createMyExemptionRequest", nil, a.askForExemption),
		a.route(http.MethodGet, myRequests+"/{id}", "getMyExemptionRequest", nil, a.getMyRequest),
		a.route(http.MethodPost, myRequests+"/{id}/withdraw", "withdrawMyExemptionRequest", nil,
			a.withdrawMyRequest),
		a.route(http.MethodGet, mirrorPath+"/packages", "listPackages", user.PackageListParams, a.listPackages),
		a.route(http.MethodGet, mirrorPath+"/package", "getPackage", user.PackageParams, a.getPackage),
		a.route(http.MethodGet, mirrorPath+"/versions", "listVersions", user.VersionListParams, a.listVersions),
		a.route(http.MethodGet, mirrorPath+"/version", "getVersion", user.VersionParams, a.getVersion),
		a.route(http.MethodPost, mirrorPath+"/version-checks", "checkVersions", nil, a.checkVersions),
	}
	return append(routes, a.mirrorRoutes()...)
}

// call is one request after the checks of its route.
type call struct {
	who user.Caller
	q   user.Query
	r   *http.Request
}

type operation func(ctx context.Context, c call) (apihttp.Answer, error)

// route returns a route that needs an API token.
func (a *api) route(method, pattern, op string, params []string, fn operation) apihttp.Route {
	return apihttp.Route{Method: method, Pattern: pattern, Operation: op, Params: params,
		Handler: a.handler(op, params, false, fn)}
}

// public returns a route without a token.
func (a *api) public(method, pattern, op string, params []string, fn operation) apihttp.Route {
	return apihttp.Route{Method: method, Pattern: pattern, Operation: op, Params: params,
		Handler: a.handler(op, params, true, fn)}
}

// handler runs the steps of a route: the check of the caller, the query, and the operation within its time limit.
func (a *api) handler(op string, params []string, public bool, fn operation) http.Handler {
	spec := apihttp.Call{Operation: op, Timeout: user.CallTimeout, Problem: problemOf, Log: a.log}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apihttp.Serve(w, r, spec, func(ctx context.Context) (apihttp.Answer, error) {
			cred := user.Credentials{Port: a.port, Authorization: r.Header.Values("Authorization"),
				Cookie: r.Header.Values("Cookie")}
			var c call
			var err error
			if public {
				err = a.core.Public(ctx, cred)
			} else {
				c.who, err = a.core.Authenticate(ctx, cred)
			}
			if err != nil {
				return apihttp.Answer{}, err
			}
			if c.q, err = user.ParseQuery(r.URL.RawQuery, params...); err != nil {
				return apihttp.Answer{}, err
			}
			c.r = r
			return fn(ctx, c)
		})
	})
}

// Handler returns the router of routes, with the problems of the core.
func Handler(routes []apihttp.Route, log *slog.Logger) http.Handler {
	return apihttp.Handler(routes, problems, log)
}

// problemOf turns an error of the core into the problem that the router writes.
func problemOf(err error) apihttp.Problem {
	var body *apihttp.BodyError
	if errors.As(err, &body) {
		out := problems(body.Code, body.Detail)
		if body.Pointer != "" {
			out.Errors = []apihttp.FieldError{{Pointer: body.Pointer, Message: body.Detail}}
		}
		return out
	}
	p := user.AsProblem(err)
	out := apihttp.Problem{Type: p.Type(), Status: p.Status(), Title: p.Title(), Detail: p.Detail, Code: p.Code,
		Existing: p.Existing, RetryAfter: p.RetryAfter}
	for _, e := range p.FieldErrors() {
		out.Errors = append(out.Errors, apihttp.FieldError(e))
	}
	return out
}

func problems(code, detail string) apihttp.Problem { return problemOf(user.NewProblem(code, detail)) }

func (a *api) me(ctx context.Context, c call) (apihttp.Answer, error) {
	m, err := a.core.Me(ctx, c.who)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: meDTO{Token: tokenOf(m.Token), Role: m.Role}}, nil
}

func (a *api) caCertificate(ctx context.Context, _ call) (apihttp.Answer, error) {
	pem, err := a.core.CACertificate(ctx)
	if err != nil {
		return apihttp.Answer{}, err
	}
	// RFC 8555, section 9.1.
	return apihttp.Answer{Status: http.StatusOK, Raw: pem, ContentType: "application/pem-certificate-chain"}, nil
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
		CreatedBy: t.CreatedBy, CreatedAt: apihttp.TimeText(t.CreatedAt), ExpiresAt: apihttp.TimeText(t.ExpiresAt),
		RevokedAt: apihttp.TimeText(t.RevokedAt), RotatedFrom: t.RotatedFrom, ReplacedBy: t.ReplacedBy,
		GraceUntil: apihttp.TimeText(t.GraceUntil), State: t.State}
	if d.Scopes == nil {
		d.Scopes = []string{}
	}
	if t.Owner != nil {
		d.Owner = &userRefDTO{ID: t.Owner.ID, Name: t.Owner.Name}
	}
	return d
}
