// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/service/user"
)

// exFake is the part of fakeCore for the requests: what the routes passed, and what the core answers.
type exFake struct {
	view    user.RequestView
	err     error
	id      string
	ifMatch []string
	ask     user.AskRequest
}

func (f *fakeCore) ListMyRequests(context.Context, user.Caller, user.Query) (user.RequestPage, error) {
	return user.RequestPage{Items: []user.RequestView{f.ex.view}, Next: "n"}, f.ex.err
}

func (f *fakeCore) AskForExemption(_ context.Context, _ user.Caller, body func(*user.AskRequest) error) (
	user.RequestView, error) {
	if err := body(&f.ex.ask); err != nil {
		return user.RequestView{}, err
	}
	return f.ex.view, f.ex.err
}

func (f *fakeCore) GetMyRequest(_ context.Context, _ user.Caller, id string) (user.RequestView, error) {
	f.ex.id = id
	return f.ex.view, f.ex.err
}

func (f *fakeCore) WithdrawMyRequest(_ context.Context, _ user.Caller, id string, ifMatch []string) (
	user.RequestView, error) {
	f.ex.id, f.ex.ifMatch = id, ifMatch
	return f.ex.view, f.ex.err
}

func post(h http.Handler, target, contentType, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRequestRoutes(t *testing.T) {
	f := &fakeCore{ex: exFake{view: user.RequestView{ID: "4", State: "open", ETag: `"r"`}}}
	h := newTestHandler(f, nil)
	const view = `{"id":"4","mirror":"","package":"","version":"","reason":"","requester":"","state":"open",` +
		`"block_code":"","created_at":"","etag":"\"r\""}`
	for _, c := range []struct {
		w    *httptest.ResponseRecorder
		want string
	}{
		{serve(h, "GET", "/api/v1/me/exemption-requests?state=open"), `200   {"items":[` + view + `],"next_cursor":"n"}`},
		{post(h, "/api/v1/me/exemption-requests", "application/json", `{"mirror":"m","package":"p","version":"1",`+
			`"reason":"r"}`), `201 /api/v1/me/exemption-requests/4 "r" ` + view},
		{serve(h, "GET", "/api/v1/me/exemption-requests/4"), `200  "r" ` + view},
		{post(h, "/api/v1/me/exemption-requests/4/withdraw", "", "", "If-Match", `"r"`), `200  "r" ` + view},
	} {
		got := fmt.Sprintf("%d %s %s %s", c.w.Code, c.w.Header().Get("Location"), c.w.Header().Get("ETag"),
			strings.TrimSpace(c.w.Body.String()))
		if got != c.want {
			t.Errorf("%s\nwant\n%s", got, c.want)
		}
	}
	want := exFake{view: f.ex.view, id: "4", ifMatch: []string{`"r"`},
		ask: user.AskRequest{Mirror: "m", Package: "p", Version: "1", Reason: "r"}}
	if !reflect.DeepEqual(f.ex, want) {
		t.Errorf("the core got %+v", f.ex)
	}
}

func TestRequestRoutesFail(t *testing.T) {
	f := &fakeCore{ex: exFake{err: user.NewProblem(user.ProblemNotFound, "d")}}
	h := newTestHandler(f, nil)
	for _, c := range []struct {
		w      *httptest.ResponseRecorder
		code   string
		at     string
		status int
	}{
		{serve(h, "GET", "/api/v1/me/exemption-requests"), "not-found", "", 404},
		{serve(h, "GET", "/api/v1/me/exemption-requests/4"), "not-found", "", 404},
		{post(h, "/api/v1/me/exemption-requests", "application/json", `{"mirror":"m"}`), "not-found", "", 404},
		{post(h, "/api/v1/me/exemption-requests", "application/json", `{"mirror":1}`), "invalid-request",
			"/mirror", 400},
		{post(h, "/api/v1/me/exemption-requests", "text/plain", `{}`), "unsupported-media-type", "", 415},
		{post(h, "/api/v1/me/exemption-requests/4/withdraw", "", ""), "not-found", "", 404},
	} {
		p := decodeProblem(t, c.w)
		if c.w.Code != c.status || p.Code != c.code || c.at != "" && (len(p.Errors) != 1 ||
			p.Errors[0].Pointer != c.at) {
			t.Errorf("%d %+v, want %d %s at %q", c.w.Code, p, c.status, c.code, c.at)
		}
	}
}

// FuzzAskBody sends any body to createMyExemptionRequest: the route answers 201 with the members it decoded, or a
// problem of the body, and never panics.
func FuzzAskBody(f *testing.F) {
	for _, s := range []string{`{"mirror":"m","package":"p","version":"1","reason":"r"}`, `{}`, `[]`, `{"mirror":1}`,
		`{"reason":"a","reason":"b"}`, `{"zz":1}`, "{\"mirror\":\"\xff\"}", ``} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		fc := &fakeCore{ex: exFake{view: user.RequestView{ID: "1"}}}
		w := post(newTestHandler(fc, nil), "/api/v1/me/exemption-requests", "application/json", raw)
		switch w.Code {
		case http.StatusCreated:
			var b askBody
			if err := json.Unmarshal([]byte(raw), &b); err != nil || user.AskRequest(b) != fc.ex.ask {
				t.Errorf("%q decoded as %+v", raw, fc.ex.ask)
			}
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
			if fc.ex.ask != (user.AskRequest{}) {
				t.Errorf("%q: a refused body reached the core: %+v", raw, fc.ex.ask)
			}
		default:
			t.Errorf("%q: %d %s", raw, w.Code, w.Body)
		}
	})
}
