// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package admin holds the admin operations that the admin API calls: the views for admins, detailed health, and the
// status endpoint (docs/concepts/06-architecture.md, "Packages"). Each operation checks its caller and its scope in
// the core; a route of internal/adminapi calls one operation and holds no logic. The package names the types of the
// core that the routes need, so that internal/adminapi imports this package only.
package admin

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service"
)

// The types of the core that the admin API uses.
type (
	Credentials = service.Credentials
	Caller      = service.APICaller
	Problem     = service.Problem
	FieldError  = service.FieldError
	Query       = service.Query
	Status      = service.Status
	Check       = service.Check
)

// AdminPort is the one port of the admin API.
const AdminPort = service.AdminAPIPort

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

// Ops are the admin operations on the API part of the core.
type Ops struct {
	api *service.API
}

// New returns the admin operations of api.
func New(api *service.API) *Ops { return &Ops{api: api} }

// Authenticate checks the caller of a request.
func (o *Ops) Authenticate(ctx context.Context, cred Credentials) (Caller, error) {
	return o.api.Authenticate(ctx, cred)
}

// Status is getStatus: the detailed health of this node.
func (o *Ops) Status(ctx context.Context, who Caller) (Status, error) { return o.api.Status(ctx, who) }
