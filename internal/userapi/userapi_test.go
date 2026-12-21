// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userapi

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
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// fakeCore answers with fixed values and errors, and records the credentials it was given.
type fakeCore struct {
	publicErr, authErr, meErr, caErr error
	me                               user.Me
	ca                               []byte
	cred                             user.Credentials
	cancel                           context.CancelFunc
	ex                               exFake
	pk                               pkFake
	mirrorErr                        error
	mirrorName                       string
}

func (f *fakeCore) Public(_ context.Context, cred user.Credentials) error {
	f.cred = cred
	return f.publicErr
}

func (f *fakeCore) Authenticate(_ context.Context, cred user.Credentials) (user.Caller, error) {
	f.cred = cred
	return user.Caller{}, f.authErr
}

func (f *fakeCore) Me(context.Context, user.Caller) (user.Me, error) {
	if f.cancel != nil {
		f.cancel()
	}
	return f.me, f.meErr
}

func (f *fakeCore) CACertificate(context.Context) ([]byte, error) { return f.ca, f.caErr }

func newTestHandler(f *fakeCore, log *slog.Logger) http.Handler {
	return Handler(Routes(f, Options{Port: user.UserPort, Logger: log}), log)
}

func TestGetMe(t *testing.T) {
	at := time.Date(2026, 12, 18, 14, 5, 0, 0, time.FixedZone("x", 3600))
	f := &fakeCore{me: user.Me{Role: "reader", Token: user.TokenView{ID: "t1", Name: "laptop", Kind: "api",
		Owner: &user.UserRef{ID: 3, Name: "bob"}, CreatedBy: "user:3", CreatedAt: at, ExpiresAt: at,
		State: "active"}}}
	h := newTestHandler(f, nil)
	w := serve(h, "GET", "/api/v1/me", "Authorization", "Bearer x", "Cookie", "a=1; b=2")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	want := `{"token":{"id":"t1","name":"laptop","kind":"api","owner":{"id":3,"name":"bob"},"scopes":[],` +
		`"created_by":"user:3","created_at":"2026-12-18T13:05:00Z","expires_at":"2026-12-18T13:05:00Z",` +
		`"state":"active"},"role":"reader"}`
	if strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("body\n%s\nwant\n%s", w.Body, want)
	}
	if f.cred.Port != user.UserPort || len(f.cred.Authorization) != 1 || strings.Join(f.cred.Cookie, ",") != "a=1; b=2" {
		t.Errorf("credentials %+v", f.cred)
	}
	f.me = user.Me{Token: user.TokenView{Scopes: []string{"packages.read"}, Mirrors: []string{"npm"}}}
	var m map[string]any
	w = serve(h, "GET", "/api/v1/me")
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || m["role"] != nil {
		t.Errorf("a machine token: %s", w.Body)
	}
}

func TestRouteErrors(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	for name, c := range map[string]struct {
		f      *fakeCore
		target string
		code   string
	}{
		"unauthenticated":   {&fakeCore{authErr: user.NewProblem(user.ProblemUnauthenticated, "d")}, "/api/v1/me", "unauthenticated"},
		"unknown parameter": {&fakeCore{}, "/api/v1/me?x=1", "invalid-request"},
		"operation fails":   {&fakeCore{meErr: errors.New("db")}, "/api/v1/me", "internal"},
		"public refused":    {&fakeCore{publicErr: user.NewProblem("setup-mode", "d")}, "/api/v1/ca-certificate", "setup-mode"},
		"public parameter":  {&fakeCore{}, "/api/v1/ca-certificate?x=1", "invalid-request"},
		"no certificate":    {&fakeCore{caErr: user.NewProblem("internal", "d")}, "/api/v1/ca-certificate", "internal"},
	} {
		w := serve(newTestHandler(c.f, log), "GET", c.target)
		if p := decodeProblem(t, w); p.Code != c.code {
			t.Errorf("%s: %+v", name, p)
		}
	}
	if !strings.Contains(buf.String(), "operation=getMe") || strings.Contains(buf.String(), "x=1") {
		t.Errorf("the log: %s", buf.String())
	}
}

func TestClientGone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &fakeCore{meErr: context.Canceled, cancel: cancel}
	r := httptest.NewRequestWithContext(ctx, "GET", "/api/v1/me", nil)
	w := httptest.NewRecorder()
	newTestHandler(f, nil).ServeHTTP(w, r)
	if w.Body.Len() != 0 {
		t.Errorf("an answer to a client that went away: %s", w.Body)
	}
}

func TestGetCaCertificate(t *testing.T) {
	f := &fakeCore{ca: []byte("-----BEGIN CERTIFICATE-----\n")}
	w := serve(newTestHandler(f, nil), "GET", "/api/v1/ca-certificate", "Authorization", "Bearer not-checked")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/pem-certificate-chain" ||
		w.Body.String() != string(f.ca) {
		t.Errorf("%d %q %s", w.Code, w.Header().Get("Content-Type"), w.Body)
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
