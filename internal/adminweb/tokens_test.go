// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

var day = 24 * time.Hour

func tokenOps() *fakeOps {
	soon := time.Now().Add(9 * day)
	return &fakeOps{
		listTokens: func(q string) (admin.TokenPage, error) {
			if strings.Contains(q, "machine=true") {
				return admin.TokenPage{Items: []admin.TokenView{
					{ID: "m1", Name: "ci-runner-1", Kind: "pull", State: user.TokenActive, ExpiresAt: soon},
					{ID: "m2", Name: "siem", Kind: "api", Scopes: []string{"audit.read"}, State: user.TokenRotated,
						GraceUntil: soon, ExpiresAt: soon.Add(day)},
				}}, nil
			}
			return admin.TokenPage{Items: []admin.TokenView{{ID: "u1", Name: "laptop", Kind: "pull",
				Owner: &admin.UserRef{ID: 3, Name: "<carol>"}, State: user.TokenActive,
				ExpiresAt: soon.Add(90 * day), Mirrors: []string{"npm-main"}}}}, nil
		},
		listUsers: func() (admin.UserPage, error) {
			return admin.UserPage{Items: []admin.UserView{{ID: 3, Name: "<carol>"}}}, nil
		},
	}
}

func TestTokenPage(t *testing.T) {
	acc := &fakeAccount{own: []user.TokenView{{ID: "o1", Name: "bob-laptop", Kind: "pull",
		Owner: &user.UserRef{ID: 1, Name: "bob"}, State: user.TokenActive}}}
	h := pagesHandler(t, "admin", acc, tokenOps())
	w := do(h, http.MethodGet, "/tokens?user=3&state=active", nil)
	expect(t, "the token page", w, http.StatusOK, "My tokens <bdi>1</bdi>", "Machine tokens <bdi>2</bdi>",
		"Create machine token...", "! expires in <bdi>8 d 23 h</bdi>", "works until", "<bdi>&lt;carol&gt;</bdi>",
		`<option value="3" selected>&lt;carol&gt;</option>`, `<option value="active" selected>active</option>`,
		`action="/tokens/o1/rotate"`, `action="/tokens/m1/rotate"`, `href="/tokens/u1/revoke"`, "audit.read")
	if strings.Contains(w.Body.String(), `action="/tokens/u1/rotate"`) {
		t.Error("a token of another user can be rotated")
	}
	expect(t, "the confirmation of a token of a user", do(h, http.MethodGet, "/tokens/u1/revoke", nil),
		http.StatusOK, "<bdi>&lt;carol&gt;</bdi>", "npm-main")
	expect(t, "the form of a machine token", do(h, http.MethodGet, "/tokens/new?machine=1", nil), http.StatusOK,
		`name="machine" value="1"`, "Create machine token", `value="audit.read"`)
}

func TestTokenPageSecurityAdmin(t *testing.T) {
	ops := tokenOps()
	ops.listTokens = func(string) (admin.TokenPage, error) {
		return admin.TokenPage{}, admin.NewProblem(admin.ProblemForbidden, "this operation needs tokens.read")
	}
	w := do(pagesHandler(t, "security-admin", &fakeAccount{}, ops), http.MethodGet, "/tokens", nil)
	expect(t, "the tokens of a security admin", w, http.StatusOK, "My tokens <bdi>0</bdi>")
	if strings.Contains(w.Body.String(), "Machine tokens") || strings.Contains(w.Body.String(), "Tokens of users") {
		t.Errorf("a security admin sees the tokens of others:\n%s", w.Body)
	}
}

func TestTokenPageFailures(t *testing.T) {
	broken := admin.NewProblem("internal", "the database is unavailable")
	tests := []struct {
		name string
		acc  *fakeAccount
		ops  func(*fakeOps)
	}{
		{"no caller", &fakeAccount{noCaller: true}, nil},
		{"own tokens", &fakeAccount{ownErr: broken}, nil},
		{"machine tokens", &fakeAccount{}, func(o *fakeOps) {
			o.listTokens = func(string) (admin.TokenPage, error) { return admin.TokenPage{}, broken }
		}},
		{"users", &fakeAccount{}, func(o *fakeOps) {
			o.listUsers = func() (admin.UserPage, error) { return admin.UserPage{}, broken }
		}},
	}
	for _, tt := range tests {
		ops := tokenOps()
		if tt.ops != nil {
			tt.ops(ops)
		}
		h := pagesHandler(t, "admin", tt.acc, ops)
		if w := do(h, http.MethodGet, "/tokens", nil); w.Code == http.StatusOK ||
			!strings.Contains(w.Body.String(), "cannot read:") {
			t.Errorf("%s: %d\n%s", tt.name, w.Code, w.Body)
		}
	}
	h := pagesHandler(t, "admin", &fakeAccount{}, tokenOps())
	expect(t, "a user filter that is no id", do(h, http.MethodGet, "/tokens?user=%01", nil),
		http.StatusBadRequest, "cannot read:")
}

func TestTokenChanges(t *testing.T) {
	var got user.TokenRequest
	acc := &fakeAccount{
		create: func(req user.TokenRequest) (user.IssuedToken, error) {
			got = req
			return user.IssuedToken{ID: "n1", Name: req.Name, Kind: "api", Scopes: []string{"audit.read"},
				ExpiresAt: time.Now().Add(day)}, nil
		},
		rotate: func(id string) (user.IssuedToken, error) {
			return user.IssuedToken{ID: "n2", Name: "ci-runner-1", Kind: "pull", OldWorksUntil: time.Now()}, nil
		},
		revoke: func(id string) error { return nil },
	}
	h := pagesHandler(t, "admin", acc, tokenOps())
	w := do(h, http.MethodPost, "/tokens", url.Values{"machine": {"1"}, "name": {"siem"}, "kind": {"api"},
		"scope": {"audit.read"}, "days": {"30"}})
	expect(t, "a machine token", w, http.StatusOK, "shown once", "api audit.read")
	if !got.Machine || got.Lifetime != 30*day || len(got.Scopes) != 1 {
		t.Errorf("the request of a machine token: %+v", got)
	}
	expect(t, "a rotation", do(h, http.MethodPost, "/tokens/m1/rotate", nil), http.StatusOK, "Old token",
		"all mirrors")
	if w := do(h, http.MethodPost, "/tokens/u1/revoke", nil); w.Code != http.StatusSeeOther {
		t.Errorf("revoke: %d", w.Code)
	}
	none := &fakeAccount{noCaller: true}
	h = pagesHandler(t, "admin", none, tokenOps())
	for _, target := range []string{"/tokens", "/tokens/m1/rotate", "/tokens/m1/revoke"} {
		form := url.Values{"name": {"x"}, "kind": {"pull"}, "days": {"9"}}
		if w := do(h, http.MethodPost, target, form); w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a caller: %d", target, w.Code)
		}
	}
}

func TestTokenRows(t *testing.T) {
	now := time.Now()
	rows := tokenRows([]user.TokenView{
		{ID: "a", Kind: "pull", State: user.TokenActive, ExpiresAt: now.Add(time.Second)},
		{ID: "b", Kind: "pull", State: user.TokenExpired, ExpiresAt: now.Add(-day)},
	}, true, now)
	if rows[0].ExpiresIn != time.Minute || rows[1].ExpiresIn != 0 || rows[1].Revoke || rows[1].Rotate {
		t.Errorf("rows: %+v", rows)
	}
	defer func() {
		if recover() == nil {
			t.Error("a fixed query that does not parse does not panic")
		}
	}()
	mustQuery(admin.TokenListParams, "nothing", "x")
}
