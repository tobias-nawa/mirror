// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// usersAccount records the changes of the users pages; err answers every change.
type usersAccount struct {
	*fakeAccount
	err     error
	changes []string
	rotate  bool
}

func (a *usersAccount) AddUser(_ context.Context, _ user.Caller, u user.NewUser) (int64, error) {
	a.changes = append(a.changes, "add "+u.Name+" "+u.Role+" "+u.Password)
	return 7, a.err
}

func (a *usersAccount) SetUserRole(_ context.Context, _ user.Caller, _ int64, role string) error {
	a.changes = append(a.changes, "role "+role)
	return a.err
}

func (a *usersAccount) SetUserDisabled(_ context.Context, _ user.Caller, _ int64, disabled bool) error {
	a.changes = append(a.changes, map[bool]string{true: "disable", false: "enable"}[disabled])
	return a.err
}

func (a *usersAccount) SetOneTimePassword(_ context.Context, _ user.Caller, _ int64, password string) error {
	a.changes = append(a.changes, "password "+password)
	return a.err
}

func (a *usersAccount) EndUserSessions(context.Context, user.Caller, int64) (int64, error) {
	a.changes = append(a.changes, "sessions")
	return 2, a.err
}

func (a *usersAccount) NewBreakGlass(_ context.Context, _ user.Caller, rotate bool) (user.BreakGlassSecret, error) {
	a.changes, a.rotate = append(a.changes, "break-glass"), rotate
	return user.BreakGlassSecret{}, a.err
}

// usersOps answers the reads of the users pages.
type usersOps struct {
	*fakeOps
	users  []admin.UserView
	err    error
	getErr error
}

func (o *usersOps) GetUser(_ context.Context, _ admin.Caller, id string) (admin.UserView, error) {
	for _, u := range o.users {
		if id == strconv.FormatInt(u.ID, 10) {
			return u, o.getErr
		}
	}
	return admin.UserView{}, admin.NewProblem("not-found", "no user has this id")
}

// badForm sends a same-origin POST whose form does not parse.
func badForm(h http.Handler, target string) int {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader("%zz"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

var someUsers = []admin.UserView{
	{ID: 1, Name: "bob", Role: "admin", Kind: "local", State: "enabled", Sessions: 1},
	{ID: 2, Name: "alice", Role: "security-admin", Kind: "oidc", State: "enabled", Sessions: 2},
	{ID: 5, Name: "<b>erin</b>", Role: "developer", Kind: "local", State: "enabled", PasswordDisabled: true},
	{ID: 6, Name: "dave", Role: "reader", Kind: "local", State: "disabled"},
	{ID: 9, Name: "break-glass", Role: "admin", Kind: "break-glass", State: "enabled"},
}

// usersHandler returns the admin web UI for bob on the users fakes.
func usersHandler(t *testing.T, acc *usersAccount, ops *usersOps) http.Handler {
	t.Helper()
	ops.fakeOps = &fakeOps{listUsers: func() (admin.UserPage, error) {
		return admin.UserPage{Items: ops.users}, ops.err
	}}
	h, err := Handler(Options{Sessions: fakeSessions{state: ready}, Account: acc, Ops: ops, Text: catalog(t),
		Version: "0.4.0", Viewer: func(context.Context) (user.Viewer, bool) {
			return user.Viewer{Name: "bob", Role: "admin"}, true
		}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestUsersList(t *testing.T) {
	acc, ops := &usersAccount{fakeAccount: &fakeAccount{}}, &usersOps{users: someUsers}
	h := usersHandler(t, acc, ops)
	w := do(h, http.MethodGet, "/users", nil)
	expect(t, "the list", w, http.StatusOK, "Users <bdi>5</bdi>", ">you<", `href="/users/2"`,
		"&lt;b&gt;erin&lt;/b&gt;", "! password disabled", "! disabled", "created <bdi>", `href="/users/break-glass"`,
		"Rotate...")
	for _, s := range []string{`href="/users/1"`, `href="/users/9"`, "<b>erin"} {
		if strings.Contains(w.Body.String(), s) {
			t.Errorf("the list has %q", s)
		}
	}
	ops.users = someUsers[:4]
	expect(t, "no break-glass admin", do(h, http.MethodGet, "/users", nil), http.StatusOK, "none", ">Create<")
	expect(t, "the form", do(h, http.MethodGet, "/users/new", nil), http.StatusOK, `value="developer" selected`,
		"15 to 128 characters")
	ops.err = admin.NewProblem("forbidden", "this operation needs a token with the scope users.read")
	for _, target := range []string{"/users", "/users/new", "/users/break-glass"} {
		expect(t, "a security admin on "+target, do(h, http.MethodGet, target, nil), http.StatusForbidden,
			"cannot read:", "users.read")
	}
	expect(t, "a break-glass secret of a security admin", do(h, http.MethodPost, "/users/break-glass", url.Values{}),
		http.StatusForbidden, "cannot read:")
	acc.noCaller = true
	expect(t, "no caller", do(h, http.MethodGet, "/users", nil), http.StatusUnauthorized, "cannot read:")
}

func TestUsersAdd(t *testing.T) {
	acc, ops := &usersAccount{fakeAccount: &fakeAccount{}}, &usersOps{users: someUsers}
	h := usersHandler(t, acc, ops)
	form := url.Values{"name": {"frank"}, "role": {"reader"}, "password": {"a long password!"},
		"repeat": {"another password"}}
	expect(t, "two passwords", do(h, http.MethodPost, "/users", form), http.StatusBadRequest,
		"the two passwords differ", `value="frank"`, `value="reader" selected`)
	form.Set("repeat", "a long password!")
	if w := do(h, http.MethodPost, "/users", form); w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != "/users" {
		t.Errorf("add: %d %v", w.Code, w.Header())
	}
	if len(acc.changes) != 1 || acc.changes[0] != "add frank reader a long password!" {
		t.Errorf("changes %q", acc.changes)
	}
	acc.err = admin.NewProblem("invalid-request", "name frank exists")
	w := do(h, http.MethodPost, "/users", form)
	expect(t, "a name that exists", w, http.StatusBadRequest, "not added: <bdi>name frank exists</bdi>")
	if strings.Contains(w.Body.String(), "a long password!") {
		t.Error("the form shows the password again")
	}
	acc.noCaller = true
	expect(t, "no caller", do(h, http.MethodPost, "/users", form), http.StatusUnauthorized, "not added:")
	if code := badForm(h, "/users"); code != http.StatusBadRequest {
		t.Errorf("a form that cannot be read: %d", code)
	}
}

func TestUsersEdit(t *testing.T) {
	acc, ops := &usersAccount{fakeAccount: &fakeAccount{}}, &usersOps{users: someUsers}
	h := usersHandler(t, acc, ops)
	expect(t, "a local user", do(h, http.MethodGet, "/users/5", nil), http.StatusOK, `action="/users/5/role"`,
		`value="developer" selected`, `href="/users/5/password"`, `action="/users/5/disable"`,
		`action="/users/5/sessions"`, `href="/tokens?user=5"`, "&lt;b&gt;erin&lt;/b&gt;")
	expect(t, "a disabled user", do(h, http.MethodGet, "/users/6", nil), http.StatusOK, `action="/users/6/enable"`)
	w := do(h, http.MethodGet, "/users/2", nil)
	expect(t, "an OIDC user", w, http.StatusOK, "security-admin")
	if strings.Contains(w.Body.String(), `action="/users/2/role"`) || strings.Contains(w.Body.String(), "/password") {
		t.Errorf("an OIDC user has a role field or a password:\n%s", w.Body)
	}
	w = do(h, http.MethodGet, "/users/1", nil)
	if strings.Contains(w.Body.String(), "<form method=\"post\" action=\"/users/1/") {
		t.Errorf("the own page has a control:\n%s", w.Body)
	}
	expect(t, "no such user", do(h, http.MethodGet, "/users/4", nil), http.StatusNotFound, "cannot read:")
	acc.noCaller = true
	expect(t, "no caller", do(h, http.MethodGet, "/users/5", nil), http.StatusUnauthorized, "cannot read:")
	acc.noCaller = false
	expect(t, "no such user, a change", do(h, http.MethodPost, "/users/4/role", url.Values{}), http.StatusNotFound,
		"cannot read:")
	if code := badForm(h, "/users/5/role"); code != http.StatusBadRequest {
		t.Errorf("a form that cannot be read: %d", code)
	}
}

func TestUsersChanges(t *testing.T) {
	acc, ops := &usersAccount{fakeAccount: &fakeAccount{}}, &usersOps{users: someUsers}
	h := usersHandler(t, acc, ops)
	for _, target := range []string{"/users/5/role", "/users/5/disable", "/users/6/enable", "/users/5/sessions"} {
		w := do(h, http.MethodPost, target, url.Values{"role": {"admin"}})
		if want := target[:len("/users/5")]; w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
			t.Errorf("%s: %d %v", target, w.Code, w.Header())
		}
	}
	if got := strings.Join(acc.changes, ","); got != "role admin,disable,enable,sessions" {
		t.Errorf("changes %q", got)
	}
	acc.err = admin.NewProblem("wrong-state", "user bob: the last enabled admin cannot be removed")
	expect(t, "the last admin", do(h, http.MethodPost, "/users/5/role", url.Values{"role": {"reader"}}),
		http.StatusConflict, "not saved: <bdi>user bob: the last enabled admin cannot be removed</bdi>")
	acc.err = errors.New("database is locked")
	w := do(h, http.MethodPost, "/users/5/disable", url.Values{})
	expect(t, "a failure", w, http.StatusInternalServerError, "not saved:")
	if strings.Contains(w.Body.String(), "locked") {
		t.Error("the page shows the text of an internal error")
	}
}

func TestUsersPassword(t *testing.T) {
	acc, ops := &usersAccount{fakeAccount: &fakeAccount{}}, &usersOps{users: someUsers}
	h := usersHandler(t, acc, ops)
	expect(t, "the form", do(h, http.MethodGet, "/users/5/password", nil), http.StatusOK,
		`action="/users/5/password"`, "ends all sessions")
	expect(t, "no such user", do(h, http.MethodGet, "/users/4/password", nil), http.StatusNotFound)
	expect(t, "no such user, a change", do(h, http.MethodPost, "/users/4/password", url.Values{}),
		http.StatusNotFound)
	form := url.Values{"password": {"a long password!"}, "repeat": {"other"}}
	expect(t, "two passwords", do(h, http.MethodPost, "/users/5/password", form), http.StatusBadRequest,
		"the two passwords differ")
	form.Set("repeat", "a long password!")
	if w := do(h, http.MethodPost, "/users/5/password", form); w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != "/users/5" {
		t.Errorf("set: %d %v", w.Code, w.Header())
	}
	acc.err = admin.NewProblem("invalid-request", "the password is on the list of common passwords")
	expect(t, "a common password", do(h, http.MethodPost, "/users/5/password", form), http.StatusBadRequest,
		"not saved: <bdi>the password is on the list of common passwords</bdi>")
	if code := badForm(h, "/users/5/password"); code != http.StatusBadRequest {
		t.Errorf("a form that cannot be read: %d", code)
	}
}

func TestUsersBreakGlass(t *testing.T) {
	acc, ops := &usersAccount{fakeAccount: &fakeAccount{}}, &usersOps{users: someUsers}
	h := usersHandler(t, acc, ops)
	expect(t, "rotate", do(h, http.MethodGet, "/users/break-glass", nil), http.StatusOK,
		"the old one stops working at once", `action="/users/break-glass"`)
	do(h, http.MethodPost, "/users/break-glass", url.Values{})
	if !acc.rotate {
		t.Error("an existing break-glass admin was not rotated")
	}
	ops.users = someUsers[:4]
	expect(t, "create", do(h, http.MethodGet, "/users/break-glass", nil), http.StatusOK,
		"creates the break-glass admin")
	do(h, http.MethodPost, "/users/break-glass", url.Values{})
	if acc.rotate {
		t.Error("a missing break-glass admin was rotated")
	}
	acc.err = admin.NewProblem("forbidden", "needs auth.write")
	expect(t, "refused", do(h, http.MethodPost, "/users/break-glass", url.Values{}), http.StatusForbidden,
		"not saved: <bdi>needs auth.write</bdi>")
	if code := badForm(h, "/users/break-glass"); code != http.StatusBadRequest {
		t.Errorf("a form that cannot be read: %d", code)
	}
}
