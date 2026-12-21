// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
)

func readsCore() *fakeCore {
	at := time.Date(2026, 12, 18, 14, 5, 0, 123456000, time.UTC)
	return &fakeCore{
		users: admin.UserPage{Next: "c1", Items: []admin.UserView{{ID: 1, Name: "alice", Role: "admin",
			Kind: "local", State: "enabled", CreatedAt: at, Sessions: 2}}},
		tokens: admin.TokenPage{Items: []admin.TokenView{{ID: "0123456789abcdef", Name: "ci", Kind: "api",
			Owner: &admin.UserRef{ID: 1, Name: "alice"}, CreatedBy: "user:1", CreatedAt: at, ExpiresAt: at,
			State: "active"}}},
		audit: admin.AuditPage{Items: []admin.AuditView{{ID: 3, Seq: 3, Node: "node-1", Time: at,
			Kind: "token.create", Actor: "user:1", ActorName: "alice", Prev: strings.Repeat("0", 64),
			Hash: strings.Repeat("a", 64)}}},
	}
}

// TestUserOfPasswordDisabled: password_disabled is there for an account with a password in mirror, and absent for
// an OIDC user, who has none.
func TestUserOfPasswordDisabled(t *testing.T) {
	if d := userOf(admin.UserView{Kind: "local", PasswordDisabled: true}); d.PasswordDisabled == nil || !*d.PasswordDisabled {
		t.Errorf("local: %+v", d)
	}
	if d := userOf(admin.UserView{Kind: "oidc"}); d.PasswordDisabled != nil {
		t.Errorf("oidc: %+v", d)
	}
}

func TestReads(t *testing.T) {
	f := readsCore()
	h := Handler(Routes(f, Options{}), nil)
	for target, want := range map[string]string{
		"/api/v1/users": `{"items":[{"id":1,"name":"alice","role":"admin","kind":"local","state":"enabled",` +
			`"must_change_password":false,"password_disabled":false,"created_at":"2026-12-18T14:05:00Z","sessions":2}],"next_cursor":"c1"}`,
		"/api/v1/users/1": `{"id":1,"name":"alice","role":"admin","kind":"local","state":"enabled",` +
			`"must_change_password":false,"password_disabled":false,"created_at":"2026-12-18T14:05:00Z","sessions":2}`,
		"/api/v1/tokens": `{"items":[{"id":"0123456789abcdef","name":"ci","kind":"api","owner":{"id":1,` +
			`"name":"alice"},"scopes":[],"created_by":"user:1","created_at":"2026-12-18T14:05:00Z",` +
			`"expires_at":"2026-12-18T14:05:00Z","state":"active"}]}`,
		"/api/v1/tokens/0123456789abcdef": `{"id":"0123456789abcdef","name":"ci","kind":"api","owner":{"id":1,` +
			`"name":"alice"},"scopes":[],"created_by":"user:1","created_at":"2026-12-18T14:05:00Z",` +
			`"expires_at":"2026-12-18T14:05:00Z","state":"active"}`,
		"/api/v1/audit": `{"items":[{"record":"entry","id":3,"node":"node-1","seq":3,` +
			`"time":"2026-12-18T14:05:00.123456Z","kind":"token.create","actor":"user:1","actor_name":"alice",` +
			`"port":"","address":"","mirror":"","package":"","version":"","file":"","code":"","would_block":"",` +
			`"reason":"","details":{},"prev_sha256":"` + strings.Repeat("0", 64) + `","sha256":"` +
			strings.Repeat("a", 64) + `"}]}`,
	} {
		w := serve(h, "GET", target)
		if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
			t.Errorf("%s: %d\n%s\nwant\n%s", target, w.Code, w.Body, want)
		}
	}
	if w := serve(h, "GET", "/api/v1/audit/node-1/3"); w.Code != 200 || strings.Join(f.args, "/") != "node-1/3" {
		t.Errorf("getAuditEntry: %d %v", w.Code, f.args)
	}
	serve(h, "GET", "/api/v1/tokens/0123456789abcdef")
	if f.args[0] != "0123456789abcdef" {
		t.Errorf("getToken got %v", f.args)
	}
}

func TestReadsFail(t *testing.T) {
	f := readsCore()
	f.readErr = admin.NewProblem(admin.ProblemNotFound, "d")
	h := Handler(Routes(f, Options{}), nil)
	for _, target := range []string{"/api/v1/users", "/api/v1/users/1", "/api/v1/tokens", "/api/v1/tokens/x",
		"/api/v1/audit", "/api/v1/audit/node-1/1"} {
		if p := decodeProblem(t, serve(h, "GET", target)); p.Code != "not-found" {
			t.Errorf("%s: %+v", target, p)
		}
	}
}
