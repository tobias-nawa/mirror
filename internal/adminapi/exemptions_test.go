// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// exFake is the part of fakeCore for exemptions: what the routes passed, and what the core answers.
type exFake struct {
	request   admin.RequestView
	exemption admin.ExemptionView
	id        string
	ifMatch   []string
	expires   time.Time
	reason    string
	grant     admin.GrantRequest
}

func (f *fakeCore) ListRequests(context.Context, admin.Caller, admin.Query) (admin.RequestPage, error) {
	return admin.RequestPage{Items: []admin.RequestView{f.ex.request}}, f.readErr
}

func (f *fakeCore) GetRequest(_ context.Context, _ admin.Caller, id string) (admin.RequestView, error) {
	f.ex.id = id
	return f.ex.request, f.readErr
}

func (f *fakeCore) ApproveRequest(_ context.Context, _ admin.Caller, id string, ifMatch []string,
	body func(*time.Time) error) (admin.RequestView, error) {
	f.ex.id, f.ex.ifMatch = id, ifMatch
	if err := body(&f.ex.expires); err != nil {
		return admin.RequestView{}, err
	}
	return f.ex.request, f.readErr
}

func (f *fakeCore) RejectRequest(_ context.Context, _ admin.Caller, id string, ifMatch []string,
	body func(*string) error) (admin.RequestView, error) {
	f.ex.id, f.ex.ifMatch = id, ifMatch
	if err := body(&f.ex.reason); err != nil {
		return admin.RequestView{}, err
	}
	return f.ex.request, f.readErr
}

func (f *fakeCore) ListExemptions(context.Context, admin.Caller, admin.Query) (admin.ExemptionPage, error) {
	return admin.ExemptionPage{Items: []admin.ExemptionView{f.ex.exemption}, Next: "n"}, f.readErr
}

func (f *fakeCore) GetExemption(_ context.Context, _ admin.Caller, id string) (admin.ExemptionView, error) {
	f.ex.id = id
	return f.ex.exemption, f.readErr
}

func (f *fakeCore) GrantExemption(_ context.Context, _ admin.Caller, body func(*admin.GrantRequest) error) (
	admin.ExemptionView, error) {
	if err := body(&f.ex.grant); err != nil {
		return admin.ExemptionView{}, err
	}
	return f.ex.exemption, f.readErr
}

func (f *fakeCore) ShortenExemption(_ context.Context, _ admin.Caller, id string, ifMatch []string,
	body func(*time.Time) error) (admin.ExemptionView, error) {
	f.ex.id, f.ex.ifMatch = id, ifMatch
	if err := body(&f.ex.expires); err != nil {
		return admin.ExemptionView{}, err
	}
	return f.ex.exemption, f.readErr
}

func (f *fakeCore) RevokeExemption(_ context.Context, _ admin.Caller, id string, ifMatch []string) error {
	f.ex.id, f.ex.ifMatch = id, ifMatch
	return f.readErr
}

func send(h http.Handler, method, target, contentType, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestExemptionRoutes(t *testing.T) {
	f := &fakeCore{ex: exFake{request: admin.RequestView{ID: "4", State: "open", ETag: `"r"`},
		exemption: admin.ExemptionView{ID: "9", Source: "database", ETag: `"e"`}}}
	h := Handler(Routes(f, Options{}), nil)
	const at = "2026-12-22T00:00:00Z"
	want := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	req := `{"id":"4","mirror":"","package":"","version":"","reason":"","requester":"","state":"open",` +
		`"block_code":"","created_at":"","etag":"\"r\""}`
	ex := `{"id":"9","mirror":"","package":"","version":"","owner":"","reason":"","expires":"","state":"",` +
		`"source":"database","etag":"\"e\""}`
	for _, c := range []struct {
		w    *httptest.ResponseRecorder
		want string
	}{
		{serve(h, "GET", "/api/v1/exemption-requests?state=open"), `200   {"items":[` + req + `]}`},
		{serve(h, "GET", "/api/v1/exemption-requests/4"), `200  "r" ` + req},
		{send(h, "POST", "/api/v1/exemption-requests/4/approve", "application/json", `{"expires":"`+at+`"}`,
			"If-Match", `"r"`), `200  "r" ` + req},
		{send(h, "POST", "/api/v1/exemption-requests/4/reject", "application/json", `{"reason":"no"}`),
			`200  "r" ` + req},
		{serve(h, "GET", "/api/v1/exemptions"), `200   {"items":[` + ex + `],"next_cursor":"n"}`},
		{serve(h, "GET", "/api/v1/exemptions/9"), `200  "e" ` + ex},
		{send(h, "POST", "/api/v1/exemptions", "application/json", `{"mirror":"m","package":"p","version":"1",`+
			`"owner":"o","reason":"r","expires":"`+at+`"}`), `201 /api/v1/exemptions/9 "e" ` + ex},
		{send(h, "PATCH", "/api/v1/exemptions/9", "application/merge-patch+json", `{"expires":"`+at+`"}`),
			`200  "e" ` + ex},
		{serve(h, "DELETE", "/api/v1/exemptions/9", "If-Match", `"e"`), "204   "},
	} {
		if got := answerOf(c.w); got != c.want {
			t.Errorf("%s\nwant\n%s", got, c.want)
		}
	}
	if !f.ex.expires.Equal(want) || f.ex.reason != "no" || f.ex.grant.Owner != "o" || !f.ex.grant.Expires.Equal(want) ||
		f.ex.id != "9" || len(f.ex.ifMatch) != 1 {
		t.Errorf("the core got %+v", f.ex)
	}
}

func TestExemptionRoutesFail(t *testing.T) {
	f := &fakeCore{readErr: admin.NewProblem(admin.ProblemNotFound, "d")}
	h := Handler(Routes(f, Options{}), nil)
	for _, c := range []struct {
		w          *httptest.ResponseRecorder
		code, at   string
		wantStatus int
	}{
		{serve(h, "GET", "/api/v1/exemption-requests"), "not-found", "", 404},
		{serve(h, "GET", "/api/v1/exemptions"), "not-found", "", 404},
		{serve(h, "GET", "/api/v1/exemptions/9"), "not-found", "", 404},
		{serve(h, "DELETE", "/api/v1/exemptions/9"), "not-found", "", 404},
		{send(h, "POST", "/api/v1/exemptions", "application/json", `{"expires":"2026-12-22"}`), "invalid-request",
			"/expires", 400},
		{send(h, "POST", "/api/v1/exemptions", "application/json", `{"expires":1}`), "invalid-request",
			"/expires", 400},
		{send(h, "POST", "/api/v1/exemption-requests/4/approve", "application/json", `{"expires":"x"}`),
			"invalid-request", "/expires", 400},
		{send(h, "POST", "/api/v1/exemption-requests/4/reject", "application/json", `{"reason":1}`),
			"invalid-request", "/reason", 400},
		{send(h, "PATCH", "/api/v1/exemptions/9", "application/json", `{"expires":"2026-12-22T00:00:00Z"}`),
			"unsupported-media-type", "", 415},
	} {
		p := decodeProblem(t, c.w)
		if c.w.Code != c.wantStatus || p.Code != c.code || c.at != "" && (len(p.Errors) != 1 ||
			p.Errors[0].Pointer != c.at) {
			t.Errorf("%d %+v, want %d %s at %q", c.w.Code, p, c.wantStatus, c.code, c.at)
		}
	}
}
