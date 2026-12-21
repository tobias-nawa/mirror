// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// fakeAccount is the core of the changes of a person. A method without a fake panics through the nil interface.
type fakeAccount struct {
	Account
	noCaller   bool
	approveOwn bool
	own        []user.TokenView
	ownErr     error
	create     func(user.TokenRequest) (user.IssuedToken, error)
	rotate     func(id string) (user.IssuedToken, error)
	revoke     func(id string) error
	// mirrors holds the answers of MirrorForm; fakeOps uses its own.
	mirrors fakeMirrors
}

func (f *fakeAccount) Caller(context.Context) (user.Caller, bool) { return user.Caller{}, !f.noCaller }

func (f *fakeAccount) MirrorNames() []string { return []string{"npm-main", "go-main"} }

func (f *fakeAccount) MirrorType(string) string { return "npm" }

func (f *fakeAccount) ApproveOwnRequest() bool { return f.approveOwn }

func (f *fakeAccount) TokenForm(_ user.Caller, machine bool) user.TokenForm {
	return user.TokenForm{Pull: true, Scopes: []string{"packages.read", "audit.read"}, Mirrors: f.MirrorNames(),
		Lifetime: 90 * 24 * time.Hour, Max: 365 * 24 * time.Hour}
}

func (f *fakeAccount) OwnTokens(context.Context, user.Caller) ([]user.TokenView, error) {
	return f.own, f.ownErr
}

func (f *fakeAccount) CreateToken(_ context.Context, _ user.Caller, req user.TokenRequest) (user.IssuedToken, error) {
	return f.create(req)
}

func (f *fakeAccount) RotateToken(_ context.Context, _ user.Caller, id string) (user.IssuedToken, error) {
	return f.rotate(id)
}

func (f *fakeAccount) RevokeToken(_ context.Context, _ user.Caller, id string) error {
	return f.revoke(id)
}

// fakeOps are the operations of the core with the answers of a test. A method without a fake panics.
type fakeOps struct {
	Ops
	listTokens     func(q string) (admin.TokenPage, error)
	listUsers      func() (admin.UserPage, error)
	listRequests   func() (admin.RequestPage, error)
	getRequest     func(id string) (admin.RequestView, error)
	approve        func(id string, ifMatch []string, expires time.Time, bodyErr error) error
	reject         func(id string, ifMatch []string, reason string) error
	listExemptions func() (admin.ExemptionPage, error)
	getExemption   func(id string) (admin.ExemptionView, error)
	grant          func(g admin.GrantRequest, bodyErr error) error
	shorten        func(id string, ifMatch []string, expires time.Time, bodyErr error) error
	revoke         func(id string, ifMatch []string) error
	mirrors        fakeMirrors
}

func (f *fakeOps) ListTokens(_ context.Context, _ admin.Caller, q admin.Query) (admin.TokenPage, error) {
	return f.listTokens(queryText(q))
}

func (f *fakeOps) ListUsers(context.Context, admin.Caller, admin.Query) (admin.UserPage, error) {
	return f.listUsers()
}

func (f *fakeOps) ListRequests(context.Context, admin.Caller, admin.Query) (admin.RequestPage, error) {
	return f.listRequests()
}

func (f *fakeOps) GetRequest(_ context.Context, _ admin.Caller, id string) (admin.RequestView, error) {
	return f.getRequest(id)
}

func (f *fakeOps) ApproveRequest(_ context.Context, _ admin.Caller, id string, ifMatch []string,
	body func(*time.Time) error) (admin.RequestView, error) {
	var t time.Time
	err := body(&t)
	return admin.RequestView{}, f.approve(id, ifMatch, t, err)
}

func (f *fakeOps) RejectRequest(_ context.Context, _ admin.Caller, id string, ifMatch []string,
	body func(*string) error) (admin.RequestView, error) {
	var s string
	_ = body(&s)
	return admin.RequestView{}, f.reject(id, ifMatch, s)
}

func (f *fakeOps) ListExemptions(context.Context, admin.Caller, admin.Query) (admin.ExemptionPage, error) {
	return f.listExemptions()
}

func (f *fakeOps) GetExemption(_ context.Context, _ admin.Caller, id string) (admin.ExemptionView, error) {
	return f.getExemption(id)
}

func (f *fakeOps) GrantExemption(_ context.Context, _ admin.Caller, body func(*admin.GrantRequest) error) (
	admin.ExemptionView, error) {
	var g admin.GrantRequest
	err := body(&g)
	return admin.ExemptionView{}, f.grant(g, err)
}

func (f *fakeOps) ShortenExemption(_ context.Context, _ admin.Caller, id string, ifMatch []string,
	body func(*time.Time) error) (admin.ExemptionView, error) {
	var t time.Time
	err := body(&t)
	return admin.ExemptionView{}, f.shorten(id, ifMatch, t, err)
}

func (f *fakeOps) RevokeExemption(_ context.Context, _ admin.Caller, id string, ifMatch []string) error {
	return f.revoke(id, ifMatch)
}

// queryText writes the parameters of q that the fakes compare, sorted.
func queryText(q admin.Query) string {
	var parts []string
	for _, name := range admin.TokenListParams {
		if v, _ := q.Text(name, 1024, nil); v != "" {
			parts = append(parts, name+"="+v)
		}
	}
	return strings.Join(parts, "&")
}

// pagesHandler returns the admin web UI with the pages after the login on the fakes, for bob with role.
func pagesHandler(t *testing.T, role string, acc *fakeAccount, ops *fakeOps) http.Handler {
	t.Helper()
	h, err := Handler(Options{Sessions: fakeSessions{state: ready}, Account: acc, Ops: ops, Text: catalog(t),
		Version: "0.4.0", Viewer: func(context.Context) (user.Viewer, bool) {
			return user.Viewer{Name: "bob", Role: role}, true
		}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// do sends a request to h: a GET without a form, a same-origin POST with one.
func do(h http.Handler, method, target string, form url.Values) *httptest.ResponseRecorder {
	var r *http.Request
	if method == http.MethodPost {
		r = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// expect fails when the answer has another status or lacks one of the texts.
func expect(t *testing.T, name string, w *httptest.ResponseRecorder, status int, texts ...string) {
	t.Helper()
	if w.Code != status {
		t.Errorf("%s: %d, want %d\n%s", name, w.Code, status, w.Body)
		return
	}
	for _, s := range texts {
		if !strings.Contains(w.Body.String(), s) {
			t.Errorf("%s: the page lacks %q\n%s", name, s, w.Body)
		}
	}
}
