// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/admin"
)

type fakeCore struct {
	authErr, statusErr error
	status             admin.Status
	cred               admin.Credentials
	cancel             context.CancelFunc
	readErr            error
	users              admin.UserPage
	tokens             admin.TokenPage
	audit              admin.AuditPage
	args               []string
	verification       admin.AuditVerification
	verifyReq          admin.AuditVerifyRequest
	entries            entryFake
	alerts             admin.AlertPage
	ex                 exFake
	st                 stFake
	set                setFake
	mi                 miFake
}

func (f *fakeCore) Authenticate(_ context.Context, cred admin.Credentials) (admin.Caller, error) {
	f.cred = cred
	return admin.Caller{}, f.authErr
}

func (f *fakeCore) ListUsers(context.Context, admin.Caller, admin.Query) (admin.UserPage, error) {
	return f.users, f.readErr
}

func (f *fakeCore) GetUser(_ context.Context, _ admin.Caller, id string) (admin.UserView, error) {
	f.args = []string{id}
	return f.users.Items[0], f.readErr
}

func (f *fakeCore) ListTokens(context.Context, admin.Caller, admin.Query) (admin.TokenPage, error) {
	return f.tokens, f.readErr
}

func (f *fakeCore) GetToken(_ context.Context, _ admin.Caller, id string) (admin.TokenView, error) {
	f.args = []string{id}
	return f.tokens.Items[0], f.readErr
}

func (f *fakeCore) ListAudit(context.Context, admin.Caller, admin.Query) (admin.AuditPage, error) {
	return f.audit, f.readErr
}

func (f *fakeCore) AuditEntry(_ context.Context, _ admin.Caller, node, seq string) (admin.AuditView, error) {
	f.args = []string{node, seq}
	return f.audit.Items[0], f.readErr
}

// VerifyAudit decodes the body as the core does: after its own checks, which the fake skips.
func (f *fakeCore) VerifyAudit(_ context.Context, _ admin.Caller, body func(*admin.AuditVerifyRequest) error) (
	admin.AuditVerification, error) {
	if err := body(&f.verifyReq); err != nil {
		return admin.AuditVerification{}, err
	}
	return f.verification, f.readErr
}

func (f *fakeCore) AuditVerification(_ context.Context, _ admin.Caller, id string) (admin.AuditVerification, error) {
	f.args = []string{id}
	return f.verification, f.readErr
}

func (f *fakeCore) Status(context.Context, admin.Caller) (admin.Status, error) {
	if f.cancel != nil {
		f.cancel()
	}
	return f.status, f.statusErr
}

func TestGetStatus(t *testing.T) {
	at := time.Date(2026, 12, 18, 14, 5, 0, 0, time.UTC)
	f := &fakeCore{status: admin.Status{Node: "node-1", Version: "1.0.0", Time: at, Ready: true,
		Checks: []admin.Check{{Name: "serving", State: "off", Since: at, Message: "m"}, {Name: "feed", State: "ok",
			Since: at}}}}
	h := Handler(Routes(f, Options{}), nil)
	w := serve(h, "GET", "/api/v1/status", "Authorization", "Bearer x", "Cookie", "c=1")
	want := `{"node":"node-1","mirror_version":"1.0.0","time":"2026-12-18T14:05:00Z","ready":true,"checks":[` +
		`{"name":"serving","state":"off","since":"2026-12-18T14:05:00Z","message":"m"},` +
		`{"name":"feed","state":"ok","since":"2026-12-18T14:05:00Z"}],"alerts":[],"truncated":false}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("%d\n%s\nwant\n%s", w.Code, w.Body, want)
	}
	if f.cred.Port != admin.AdminPort || len(f.cred.Authorization) != 1 || f.cred.Cookie[0] != "c=1" {
		t.Errorf("credentials %+v", f.cred)
	}
	f.status = admin.Status{}
	if w := serve(h, "GET", "/api/v1/status"); !strings.Contains(w.Body.String(), `"checks":[]`) ||
		strings.Contains(w.Body.String(), `"time"`) && !strings.Contains(w.Body.String(), `"time":""`) {
		t.Errorf("an empty status: %s", w.Body)
	}
}

func TestStatusErrors(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	for name, c := range map[string]struct {
		f      *fakeCore
		target string
		code   string
	}{
		"unauthenticated":   {&fakeCore{authErr: admin.NewProblem(admin.ProblemUnauthenticated, "d")}, "/api/v1/status", "unauthenticated"},
		"unknown parameter": {&fakeCore{}, "/api/v1/status?x=1", "invalid-request"},
		"rate-limited":      {&fakeCore{statusErr: &admin.Problem{Code: admin.ProblemRateLimited, RetryAfter: 3}}, "/api/v1/status", "rate-limited"},
		"operation fails":   {&fakeCore{statusErr: errors.New("db")}, "/api/v1/status", "internal"},
	} {
		w := serve(Handler(Routes(c.f, Options{Logger: log}), log), "GET", c.target)
		if p := decodeProblem(t, w); p.Code != c.code {
			t.Errorf("%s: %+v", name, p)
		}
	}
	if !strings.Contains(buf.String(), "operation=getStatus") || strings.Contains(buf.String(), "x=1") {
		t.Errorf("the log: %s", buf.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	f := &fakeCore{statusErr: context.Canceled, cancel: cancel}
	w := httptest.NewRecorder()
	Handler(Routes(f, Options{}), nil).ServeHTTP(w, httptest.NewRequestWithContext(ctx, "GET", "/api/v1/status", nil))
	if w.Body.Len() != 0 {
		t.Errorf("an answer to a client that went away: %s", w.Body)
	}
}

func serve(h http.Handler, method, target string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// decodeProblem decodes a problem answer.
func decodeProblem(t *testing.T, w *httptest.ResponseRecorder) apihttp.Problem {
	t.Helper()
	var p apihttp.Problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatalf("not a problem: %s", w.Body)
	}
	if w.Header().Get("Content-Type") != "application/problem+json" || p.Status != w.Code {
		t.Errorf("problem %d with %q: %+v", w.Code, w.Header().Get("Content-Type"), p)
	}
	return p
}

// TestRouterProblems checks that the router writes the problems of the core, with their type and title.
func TestRouterProblems(t *testing.T) {
	w := serve(Handler(nil, nil), "GET", "/api/v1/nothing")
	if p := decodeProblem(t, w); p.Code != "not-found" || !strings.HasSuffix(p.Type, "api-problems.md#not-found") ||
		p.Title == "" {
		t.Errorf("%+v", p)
	}
}
