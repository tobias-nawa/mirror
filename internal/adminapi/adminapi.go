// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package adminapi holds the routes of the admin API under /api/v1, the status endpoint with the active alerts
// included (docs/concepts/08-api.md). Only the admin port serves them. A route calls one operation of
// internal/service/admin and holds no logic: the operation checks the caller and its scope.
package adminapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// Core is what the routes call. *admin.Ops implements it.
type Core interface {
	Authenticate(ctx context.Context, cred admin.Credentials) (admin.Caller, error)
	Status(ctx context.Context, who admin.Caller) (admin.Status, error)
	ListAlerts(ctx context.Context, who admin.Caller, q admin.Query) (admin.AlertPage, error)
	GetAlert(ctx context.Context, who admin.Caller, id string) (admin.AlertView, error)
	ListUsers(ctx context.Context, who admin.Caller, q admin.Query) (admin.UserPage, error)
	GetUser(ctx context.Context, who admin.Caller, id string) (admin.UserView, error)
	ListTokens(ctx context.Context, who admin.Caller, q admin.Query) (admin.TokenPage, error)
	GetToken(ctx context.Context, who admin.Caller, id string) (admin.TokenView, error)
	ListAudit(ctx context.Context, who admin.Caller, q admin.Query) (admin.AuditPage, error)
	AuditEntry(ctx context.Context, who admin.Caller, node, seq string) (admin.AuditView, error)
	VerifyAudit(ctx context.Context, who admin.Caller, body func(*admin.AuditVerifyRequest) error) (
		admin.AuditVerification, error)
	AuditVerification(ctx context.Context, who admin.Caller, id string) (admin.AuditVerification, error)
	ListEntries(ctx context.Context, who admin.Caller, list admin.EntryList, q admin.Query) (admin.EntryPage, error)
	GetEntry(ctx context.Context, who admin.Caller, list admin.EntryList, id string) (admin.EntryView, error)
	CreateEntry(ctx context.Context, who admin.Caller, list admin.EntryList,
		body func(*admin.EntryRequest) error) (admin.EntryView, error)
	DeleteEntry(ctx context.Context, who admin.Caller, list admin.EntryList, id string, ifMatch []string) error
	ListRequests(ctx context.Context, who admin.Caller, q admin.Query) (admin.RequestPage, error)
	GetRequest(ctx context.Context, who admin.Caller, id string) (admin.RequestView, error)
	ApproveRequest(ctx context.Context, who admin.Caller, id string, ifMatch []string,
		body func(*time.Time) error) (admin.RequestView, error)
	RejectRequest(ctx context.Context, who admin.Caller, id string, ifMatch []string,
		body func(*string) error) (admin.RequestView, error)
	ListExemptions(ctx context.Context, who admin.Caller, q admin.Query) (admin.ExemptionPage, error)
	GetExemption(ctx context.Context, who admin.Caller, id string) (admin.ExemptionView, error)
	GrantExemption(ctx context.Context, who admin.Caller, body func(*admin.GrantRequest) error) (
		admin.ExemptionView, error)
	ShortenExemption(ctx context.Context, who admin.Caller, id string, ifMatch []string,
		body func(*time.Time) error) (admin.ExemptionView, error)
	RevokeExemption(ctx context.Context, who admin.Caller, id string, ifMatch []string) error
	Storage(ctx context.Context, who admin.Caller) (admin.StorageView, error)
	ListBlobs(ctx context.Context, who admin.Caller, q admin.Query) (admin.BlobPage, error)
	ListBlobUses(ctx context.Context, who admin.Caller, sha256 string, q admin.Query) (admin.BlobUsePage, error)
	EvictBlob(ctx context.Context, who admin.Caller, sha256 string) error
	ListQuarantined(ctx context.Context, who admin.Caller, q admin.Query) (admin.QuarantinedPage, error)
	GetQuarantined(ctx context.Context, who admin.Caller, sha256 string) (admin.QuarantinedView, error)
	DeleteQuarantined(ctx context.Context, who admin.Caller, sha256 string, ifMatch []string) error
	QuarantinedContent(ctx context.Context, who admin.Caller, sha256 string) (admin.Download, error)
	ListReleases(ctx context.Context, who admin.Caller, q admin.Query) (admin.ReleasePage, error)
	GetRelease(ctx context.Context, who admin.Caller, id string) (admin.ReleaseView, error)
	CreateRelease(ctx context.Context, who admin.Caller, body func(*admin.ReleaseRequest) error) (
		admin.ReleaseView, error)
	DeleteRelease(ctx context.Context, who admin.Caller, id string, ifMatch []string) error
	ExportAudit(ctx context.Context, who admin.Caller, q admin.Query) (admin.AuditExport, error)
	ListPins(ctx context.Context, who admin.Caller, q admin.Query) (admin.PinPage, error)
	GetPin(ctx context.Context, who admin.Caller, id string) (admin.PinView, error)
	CreatePin(ctx context.Context, who admin.Caller, body func(*admin.PinRequest) error) (admin.PinView, error)
	DeletePin(ctx context.Context, who admin.Caller, id string, ifMatch []string) error
	ListSettings(ctx context.Context, who admin.Caller, q admin.Query) (admin.SettingsView, error)
	UpdateSettings(ctx context.Context, who admin.Caller, ifMatch []string, body func() ([]byte, error)) (
		admin.SettingsView, error)
	ListNamespaces(ctx context.Context, who admin.Caller, q admin.Query) (admin.NamespacePage, error)
	GetNamespace(ctx context.Context, who admin.Caller, id string) (admin.Namespace, error)
	CreateNamespace(ctx context.Context, who admin.Caller, body func(*admin.NamespaceRequest) error) (
		admin.Namespace, error)
	DeleteNamespace(ctx context.Context, who admin.Caller, id string, ifMatch []string) error
	MirrorConfig(ctx context.Context, who admin.Caller, name string) (admin.MirrorConfig, error)
	CreateMirror(ctx context.Context, who admin.Caller, body func(*admin.MirrorCreate) error) (admin.MirrorConfig,
		error)
	UpdateMirror(ctx context.Context, who admin.Caller, name string, ifMatch []string,
		body func(*admin.MirrorPatch) error) (admin.MirrorConfig, error)
	DeleteMirror(ctx context.Context, who admin.Caller, name string, ifMatch []string) error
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
func Routes(core Core, opts Options) []apihttp.Route {
	a := &api{core: core, log: opts.Logger}
	if a.log == nil {
		a.log = slog.Default()
	}
	routes := []apihttp.Route{
		a.route(http.MethodGet, "/api/v1/status", "getStatus", nil, a.status),
		a.route(http.MethodGet, "/api/v1/alerts", "listAlerts", admin.AlertListParams, a.listAlerts),
		a.route(http.MethodGet, "/api/v1/alerts/{id}", "getAlert", nil, a.getAlert),
		a.route(http.MethodGet, "/api/v1/users", "listUsers", admin.UserListParams, a.listUsers),
		a.route(http.MethodGet, "/api/v1/users/{id}", "getUser", nil, a.getUser),
		a.route(http.MethodGet, "/api/v1/tokens", "listTokens", admin.TokenListParams, a.listTokens),
		a.route(http.MethodGet, "/api/v1/tokens/{id}", "getToken", nil, a.getToken),
		a.route(http.MethodGet, "/api/v1/audit", "listAuditEntries", admin.AuditListParams, a.listAudit),
		a.route(http.MethodGet, "/api/v1/audit/{node}/{seq}", "getAuditEntry", nil, a.getAuditEntry),
		a.route(http.MethodPost, "/api/v1/audit/verifications", "verifyAuditChain", nil, a.verifyAuditChain),
		a.route(http.MethodGet, "/api/v1/audit/verifications/{id}", "getAuditVerification", nil,
			a.getAuditVerification),
	}
	routes = append(routes, a.entryRoutes(admin.DenyList, "/api/v1/deny-entries", "Deny")...)
	routes = append(routes, a.entryRoutes(admin.AllowList, "/api/v1/allow-entries", "Allow")...)
	routes = append(routes, a.settingsRoutes()...)
	routes = append(routes, a.mirrorRoutes()...)
	routes = append(routes, a.exemptionRoutes()...)
	return append(routes, a.storageRoutes()...)
}

// call is one request after the checks of its route.
type call struct {
	who admin.Caller
	q   admin.Query
	r   *http.Request
}

type operation func(ctx context.Context, c call) (apihttp.Answer, error)

// route returns a route that needs an API token.
func (a *api) route(method, pattern, op string, params []string, fn operation) apihttp.Route {
	return apihttp.Route{Method: method, Pattern: pattern, Operation: op, Params: params,
		Handler: a.handler(op, params, fn)}
}

// handler runs the steps of a route: the check of the caller, the query, and the operation within its time limit.
func (a *api) handler(op string, params []string, fn operation) http.Handler {
	return a.handlerWithin(op, params, admin.CallTimeout, fn)
}

// handlerWithin is handler with the time limit of the call.
func (a *api) handlerWithin(op string, params []string, limit time.Duration, fn operation) http.Handler {
	spec := apihttp.Call{Operation: op, Timeout: limit, Problem: problemOf, Log: a.log}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apihttp.Serve(w, r, spec, func(ctx context.Context) (apihttp.Answer, error) {
			cred := admin.Credentials{Port: admin.AdminPort, Authorization: r.Header.Values("Authorization"),
				Cookie: r.Header.Values("Cookie")}
			var c call
			var err error
			if c.who, err = a.core.Authenticate(ctx, cred); err != nil {
				return apihttp.Answer{}, err
			}
			if c.q, err = admin.ParseQuery(r.URL.RawQuery, params...); err != nil {
				return apihttp.Answer{}, err
			}
			c.r = r
			return fn(ctx, c)
		})
	})
}

// Handler returns the router of routes, with the problems of the core. The admin port serves the routes of the
// user API too; their errors come from the same core and become the same problems.
func Handler(routes []apihttp.Route, log *slog.Logger) http.Handler {
	return apihttp.Handler(routes, problems, log)
}

// problemOf turns an error of the core, or a body that apihttp refused, into the problem that the router writes.
func problemOf(err error) apihttp.Problem {
	var body *apihttp.BodyError
	if errors.As(err, &body) {
		out := problems(body.Code, body.Detail)
		if body.Pointer != "" {
			out.Errors = []apihttp.FieldError{{Pointer: body.Pointer, Message: body.Detail}}
		}
		return out
	}
	p := admin.AsProblem(err)
	out := apihttp.Problem{Type: p.Type(), Status: p.Status(), Title: p.Title(), Detail: p.Detail, Code: p.Code,
		Existing: p.Existing, RetryAfter: p.RetryAfter}
	for _, e := range p.FieldErrors() {
		out.Errors = append(out.Errors, apihttp.FieldError(e))
	}
	return out
}

func problems(code, detail string) apihttp.Problem { return problemOf(admin.NewProblem(code, detail)) }

func (a *api) status(ctx context.Context, c call) (apihttp.Answer, error) {
	s, err := a.core.Status(ctx, c.who)
	if err != nil {
		return apihttp.Answer{}, err
	}
	d := statusDTO{Node: s.Node, MirrorVersion: s.Version, Time: apihttp.TimeText(s.Time), Ready: s.Ready,
		Checks: []checkDTO{}, Alerts: make([]alertDTO, 0, len(s.Alerts)), Truncated: s.Truncated}
	for _, v := range s.Alerts {
		d.Alerts = append(d.Alerts, alertOf(v))
	}
	for _, ch := range s.Checks {
		d.Checks = append(d.Checks, checkDTO{Name: ch.Name, State: ch.State, Since: apihttp.TimeText(ch.Since),
			Message: ch.Message})
	}
	return apihttp.Answer{Status: http.StatusOK, Body: d}, nil
}

// statusDTO is the schema Status.
type statusDTO struct {
	Node          string     `json:"node"`
	MirrorVersion string     `json:"mirror_version"`
	Time          string     `json:"time"`
	Ready         bool       `json:"ready"`
	Checks        []checkDTO `json:"checks"`
	Alerts        []alertDTO `json:"alerts"`
	Truncated     bool       `json:"truncated"`
}

// checkDTO is the schema Check.
type checkDTO struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Since   string `json:"since"`
	Message string `json:"message,omitempty"`
}
