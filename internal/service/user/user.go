// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package user holds the user operations that the user API calls: what a reader or a developer may do
// (docs/concepts/06-architecture.md, "Packages"). Each operation checks its caller and its scope in the core; a
// route of internal/userapi calls one operation and holds no logic. The package names the types of the core that
// the routes need, so that internal/userapi imports this package only.
package user

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/exemptions"
	"github.com/tobias-nawa/mirror/internal/service/mirrors"
	"github.com/tobias-nawa/mirror/internal/service/packages"
)

// The types of the core that the user API uses.
type (
	Credentials = service.Credentials
	Caller      = service.APICaller
	Problem     = service.Problem
	FieldError  = service.FieldError
	Query       = service.Query
	Port        = service.APIPort
	Me          = service.Me
	TokenView   = service.TokenView
	UserRef     = service.UserRef
)

// The states of a token.
const (
	TokenActive  = service.TokenActive
	TokenRotated = service.TokenRotated
	TokenExpired = service.TokenExpired
	TokenRevoked = service.TokenRevoked
)

// The ports of the user API: the user port, and the admin port, which serves the user API too.
const (
	UserPort  = service.UserAPIPort
	AdminPort = service.AdminAPIPort
)

// CallTimeout is the time limit of one call.
const CallTimeout = service.CallTimeout

// The problem codes that the routes write themselves.
const (
	ProblemInvalidRequest       = service.ProblemInvalidRequest
	ProblemCrossOrigin          = service.ProblemCrossOrigin
	ProblemNotFound             = service.ProblemNotFound
	ProblemMethodNotAllowed     = service.ProblemMethodNotAllowed
	ProblemUnauthenticated      = service.ProblemUnauthenticated
	ProblemRateLimited          = service.ProblemRateLimited
	ProblemAlreadyExists        = service.ProblemAlreadyExists
	ProblemJobRunning           = service.ProblemJobRunning
	ProblemRequestTooLarge      = service.ProblemRequestTooLarge
	ProblemUnsupportedMediaType = service.ProblemUnsupportedMediaType
)

// ParseQuery checks the query of a request against the parameters of an operation.
func ParseQuery(raw string, known ...string) (Query, error) { return service.ParseQuery(raw, known...) }

// AsProblem returns the problem of an error of an operation.
func AsProblem(err error) *Problem { return service.AsProblem(err) }

// NewProblem returns a problem with a code of docs/use/api-problems.md.
func NewProblem(code, detail string) *Problem { return service.NewProblem(code, detail) }

// Ops are the user operations on the API part of the core.
type Ops struct {
	api *service.API
	ex  *exemptions.Ops
	mi  *mirrors.Ops
	pk  *packages.Ops
}

// New returns the user operations of api.
func New(api *service.API) *Ops {
	return &Ops{api: api, ex: exemptions.New(api), mi: mirrors.New(api), pk: packages.New(api)}
}

// Public runs the checks of a route without a token.
func (o *Ops) Public(ctx context.Context, cred Credentials) error { return o.api.Public(ctx, cred) }

// Authenticate checks the caller of a request.
func (o *Ops) Authenticate(ctx context.Context, cred Credentials) (Caller, error) {
	return o.api.Authenticate(ctx, cred)
}

// Me is getMe: the token that calls, and the role of its owner now.
func (o *Ops) Me(ctx context.Context, who Caller) (Me, error) { return o.api.Me(ctx, who) }

// CACertificate is getCaCertificate: the CA certificate of mirror in PEM.
func (o *Ops) CACertificate(context.Context) ([]byte, error) { return o.api.CACertificate() }
