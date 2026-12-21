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
	"github.com/tobias-nawa/mirror/internal/service/exemptions"
	"github.com/tobias-nawa/mirror/internal/service/malware"
	"github.com/tobias-nawa/mirror/internal/service/mirrors"
	"github.com/tobias-nawa/mirror/internal/service/pins"
	"github.com/tobias-nawa/mirror/internal/service/settings"
	"github.com/tobias-nawa/mirror/internal/service/storage"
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
	UserView    = service.UserView
	TokenView   = service.TokenView
	UserRef     = service.UserRef
	AuditView   = service.AuditView
	UserPage    = service.Page[service.UserView]
	TokenPage   = service.Page[service.TokenView]
	AuditPage   = service.Page[service.AuditView]
	// AlertView is an alert as a token reads it: never who acknowledged or the note.
	AlertView    = service.AlertView
	AlertSubject = service.AlertSubject
	AlertPage    = service.Page[service.AlertView]
)

// The query parameters of the list operations.
var (
	UserListParams  = service.UserListParams
	TokenListParams = service.TokenListParams
	AuditListParams = service.AuditListParams
	AlertListParams = service.AlertListParams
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
	ProblemForbidden            = service.ProblemForbidden
	ProblemRateLimited          = service.ProblemRateLimited
	ProblemAlreadyExists        = service.ProblemAlreadyExists
	ProblemJobRunning           = service.ProblemJobRunning
	ProblemRequestTooLarge      = service.ProblemRequestTooLarge
	ProblemUnsupportedMediaType = service.ProblemUnsupportedMediaType
	ProblemSetInFile            = service.ProblemSetInFile
	ProblemPreconditionFailed   = service.ProblemPreconditionFailed
	ProblemReleaseNotAllowed    = service.ProblemReleaseNotAllowed
)

// ParseQuery checks the query of a request against the parameters of an operation.
func ParseQuery(raw string, known ...string) (Query, error) { return service.ParseQuery(raw, known...) }

// AsProblem returns the problem of an error of an operation.
func AsProblem(err error) *Problem { return service.AsProblem(err) }

// NewProblem returns a problem with a code of docs/use/api-problems.md.
func NewProblem(code, detail string) *Problem { return service.NewProblem(code, detail) }

// Ops are the admin operations on the API part of the core.
type Ops struct {
	api  *service.API
	ex   *exemptions.Ops
	mi   *mirrors.Ops
	pins *pins.Ops
	set  *settings.Ops
	st   *storage.Ops
	mw   *malware.Ops
}

// New returns the admin operations of api.
func New(api *service.API) *Ops {
	return &Ops{api: api, ex: exemptions.New(api), mi: mirrors.New(api), pins: pins.New(api), set: settings.New(api),
		st: storage.New(api), mw: malware.New(api)}
}

// Authenticate checks the caller of a request.
func (o *Ops) Authenticate(ctx context.Context, cred Credentials) (Caller, error) {
	return o.api.Authenticate(ctx, cred)
}

// Status is getStatus: the detailed health of this node.
func (o *Ops) Status(ctx context.Context, who Caller) (Status, error) { return o.api.Status(ctx, who) }

// ListUsers returns one page of the users.
func (o *Ops) ListUsers(ctx context.Context, who Caller, q Query) (UserPage, error) {
	return o.api.ListUsers(ctx, who, q)
}

// GetUser returns one user.
func (o *Ops) GetUser(ctx context.Context, who Caller, id string) (UserView, error) {
	return o.api.GetUser(ctx, who, id)
}

// ListTokens returns one page of the tokens.
func (o *Ops) ListTokens(ctx context.Context, who Caller, q Query) (TokenPage, error) {
	return o.api.ListTokens(ctx, who, q)
}

// GetToken returns one token, never its value.
func (o *Ops) GetToken(ctx context.Context, who Caller, id string) (TokenView, error) {
	return o.api.GetToken(ctx, who, id)
}

// ListAudit returns one page of the audit log of this node.
func (o *Ops) ListAudit(ctx context.Context, who Caller, q Query) (AuditPage, error) {
	return o.api.ListAudit(ctx, who, q)
}

// AuditEntry returns one audit log entry.
func (o *Ops) AuditEntry(ctx context.Context, who Caller, node, seq string) (AuditView, error) {
	return o.api.AuditEntry(ctx, who, node, seq)
}

// ListAlerts returns one page of the alerts, the newest first. No operation of the admin API acknowledges an alert
// (decision 0051).
func (o *Ops) ListAlerts(ctx context.Context, who Caller, q Query) (AlertPage, error) {
	return o.api.ListAlerts(ctx, who, q)
}

// GetAlert returns one alert.
func (o *Ops) GetAlert(ctx context.Context, who Caller, id string) (AlertView, error) {
	return o.api.GetAlert(ctx, who, id)
}

// The types of the chain check of the audit log.
type (
	AuditVerifyRequest = service.AuditVerifyRequest
	AuditHeadText      = service.AuditHeadText
	AuditVerification  = service.AuditVerification
	Job                = service.Job
)

// The states of a job.
const (
	JobRunning = service.JobRunning
	JobDone    = service.JobDone
	JobFailed  = service.JobFailed
)

// The reasons of a failed job.
const (
	JobTimeLimit = service.JobTimeLimit
	JobStopped   = service.JobStopped
	JobDatabase  = service.JobDatabase
	JobInternal  = service.JobInternal
)

// AuditVerificationPath is the path of the result of a chain check.
func AuditVerificationPath(id string) string { return service.AuditVerificationPath(id) }

// VerifyAudit starts a chain check of the audit log; body decodes the request after the check of the scope.
func (o *Ops) VerifyAudit(ctx context.Context, who Caller, body func(*AuditVerifyRequest) error) (AuditVerification,
	error) {
	return o.api.VerifyAudit(ctx, who, body)
}

// AuditVerification returns a chain check of this node.
func (o *Ops) AuditVerification(ctx context.Context, who Caller, id string) (AuditVerification, error) {
	return o.api.AuditVerificationOf(ctx, who, id)
}

// The types of the deny and allow entries.
type (
	EntryView    = service.EntryView
	EntryRequest = service.EntryRequest
	EntryList    = service.EntryList
	EntryPage    = service.Page[service.EntryView]
)

// The two lists of entries.
const (
	DenyList  = service.DenyList
	AllowList = service.AllowList
)

// EntryListParams are the query parameters of the lists of entries.
var EntryListParams = service.EntryListParams

// EntryPath is the path of an entry.
func EntryPath(list EntryList, id string) string { return service.EntryPath(list, id) }

// ListEntries returns one page of the deny or allow entries.
func (o *Ops) ListEntries(ctx context.Context, who Caller, list EntryList, q Query) (EntryPage, error) {
	return o.api.ListEntries(ctx, who, list, q)
}

// GetEntry returns one deny or allow entry.
func (o *Ops) GetEntry(ctx context.Context, who Caller, list EntryList, id string) (EntryView, error) {
	return o.api.GetEntry(ctx, who, list, id)
}

// CreateEntry adds a deny or allow entry; body decodes the request after the check of the scope.
func (o *Ops) CreateEntry(ctx context.Context, who Caller, list EntryList, body func(*EntryRequest) error) (
	EntryView, error) {
	return o.api.CreateEntry(ctx, who, list, body)
}

// DeleteEntry removes a deny or allow entry of the database; ifMatch are the If-Match headers of the request.
func (o *Ops) DeleteEntry(ctx context.Context, who Caller, list EntryList, id string, ifMatch []string) error {
	return o.api.DeleteEntry(ctx, who, list, id, ifMatch)
}
