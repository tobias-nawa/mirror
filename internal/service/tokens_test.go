// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/store"
)

// issue creates a machine token as an operator on the host and returns it as the client sends it.
func issue(t *testing.T, m *auth.Manager, req auth.TokenRequest) string {
	t.Helper()
	req.Machine = true
	tk, err := m.CreateToken(context.Background(), operator("root"), req)
	if err != nil {
		t.Fatalf("CreateToken %s: %v", req.Name, err)
	}
	return tk.Secret.Reveal()
}

func TestTokenCheckOfAuth(t *testing.T) {
	st, bs, _ := openStores(t)
	ctx := context.Background()
	m, log := accounts(t, st)
	pull := issue(t, m, auth.TokenRequest{Kind: auth.PullToken, Name: "ci"})
	other := issue(t, m, auth.TokenRequest{Kind: auth.PullToken, Name: "other", Mirrors: []string{"other"}})
	api := issue(t, m, auth.TokenRequest{Kind: auth.APIToken, Name: "api", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	tokens := NewTokens(m)

	who, err := tokens.Authenticate(ctx, pull)
	if err != nil || who.TokenID == "" {
		t.Fatalf("Authenticate(pull) = %+v, %v", who, err)
	}
	if err := tokens.MayPull(ctx, who, "main"); err != nil {
		t.Errorf("MayPull(main): %v", err)
	}
	who, err = tokens.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	if err := tokens.MayPull(ctx, who, "main"); !errors.Is(err, ErrForbidden) {
		t.Errorf("MayPull of a token for another mirror: %v", err)
	}
	for name, tok := range map[string]string{"api token": api, "unknown": pull + "0", "empty": ""} {
		if _, err := tokens.Authenticate(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Authenticate(%s): %v", name, err)
		}
	}
	if err := tokens.MayPull(ctx, Caller{TokenID: "x"}, "main"); !errors.Is(err, ErrForbidden) {
		t.Errorf("MayPull of a caller Tokens did not make: %v", err)
	}

	// Through the core, as the repository port hands a token to it.
	s := config.Defaults()
	s.Repository.PublicURL = "https://mirror.example"
	s.Mirrors["main"] = &config.Mirror{Type: "pypi", Upstream: "https://pypi.example/"}
	core, err := New(Options{Settings: s, Store: st, Blobs: bs, Audit: log, Auth: tokens,
		Upstreams: map[string]Doer{"main": http.DefaultClient}})
	if err != nil {
		t.Fatal(err)
	}
	a := &fakeAdapter{typ: "pypi", rewrites: true}
	for tok, want := range map[string]int{pull: http.StatusOK, api: http.StatusUnauthorized,
		other: http.StatusForbidden} {
		if status, _ := send(t, core, a, ecosystem.Pull{Mirror: "main", Method: http.MethodGet, Path: "root"},
			tok); status != want {
			t.Errorf("status = %d, want %d", status, want)
		}
	}
}

// TestListCursorOfAnotherList: a cursor is bound to its list and its filters, so a cursor of the token list does
// not page the user list, and a cursor of the user list does not page the token list.
func TestListCursorOfAnotherList(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	users, err := x.api.ListUsers(ctx, x.who, query(t, "limit=1", UserListParams))
	if err != nil || users.Next == "" {
		t.Fatalf("users: %+v, %v", users, err)
	}
	tokens, err := x.api.ListTokens(ctx, x.who, query(t, "limit=1", TokenListParams))
	if err != nil || tokens.Next == "" {
		t.Fatalf("tokens: %+v, %v", tokens, err)
	}
	if _, err := x.api.ListUsers(ctx, x.who, query(t, "cursor="+tokens.Next, UserListParams)); codeOf(err) !=
		ProblemInvalidRequest {
		t.Errorf("users with a cursor of tokens: %v", err)
	}
	if _, err := x.api.ListTokens(ctx, x.who, query(t, "cursor="+users.Next, TokenListParams)); codeOf(err) !=
		ProblemInvalidRequest {
		t.Errorf("tokens with a cursor of users: %v", err)
	}
}

// TestListTokensNameOverCursor: internal/auth keeps a token name to 64 bytes, but a row written past it, such as
// by a later version, can hold a longer one. A page that ends on such a name fails with internal instead of handing
// out a cursor that the next request refuses; a page that does not end on it is served.
func TestListTokensNameOverCursor(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	row, err := x.st.Token(ctx, x.personal)
	if err != nil {
		t.Fatal(err)
	}
	row.ID, row.Name, row.SecretSHA256 = "00000000000000aa", strings.Repeat("z", maxCursorPart+1), [32]byte{1}
	if err := x.st.WriteAgreed(ctx, func(a *store.Agreed) error { return a.CreateToken(ctx, row) }); err != nil {
		t.Fatal(err)
	}
	if _, err := x.api.ListTokens(ctx, x.who, query(t, "sort=-name&limit=1", TokenListParams)); codeOf(err) !=
		ProblemInternal {
		t.Errorf("a page that ends on the long name: %v", err)
	}
	p, err := x.api.ListTokens(ctx, x.who, query(t, "sort=name&limit=5", TokenListParams))
	if err != nil || len(p.Items) != 3 || p.Next != "" || p.Items[2].Name != row.Name {
		t.Errorf("the whole list: %+v, %v", p, err)
	}
}

// TestPersonFailsClosed: the user behind a machine token is read from the database; a read that fails is internal,
// never a person.
func TestPersonFailsClosed(t *testing.T) {
	x := newAccountsTest(t)
	ctx := addrCtx("192.0.2.1")
	alice := auth.PersonActor(x.admin).From(auth.Origin{Port: auth.AdminPort,
		Address: netip.MustParseAddr("192.0.2.1")})
	tok, err := x.m.CreateToken(ctx, alice, auth.TokenRequest{Kind: auth.APIToken, Name: "ci", Machine: true,
		Scopes: []auth.Scope{auth.ExemptionsRequest}, Port: auth.AdminPort})
	if err != nil {
		t.Fatal(err)
	}
	who, err := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok.Secret.Reveal()))
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	var name string
	sweepAPI(t, "Person", func(fctx context.Context) error {
		id, name, err = x.api.Person(fctx, who)
		return err
	})
	if id != x.admin.ID || name != "alice" {
		t.Errorf("Person = %d %q", id, name)
	}
}

// webChanges returns the web cores of both ports on a new database with the mirror npm-main and own approval on,
// the first admin alice, and a context with alice's session on the admin port.
func webChanges(t *testing.T) (map[auth.Port]*Web, context.Context, auth.Person) {
	t.Helper()
	st, _, _ := openStores(t)
	log, err := audit.New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	al, err := alerts.New(alerts.Options{Store: st, Audit: log, Node: "node-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	m, err := auth.NewManager(st, auth.DefaultSettings(), AuthAuditWithAlerts(log, al))
	if err != nil {
		t.Fatal(err)
	}
	s := config.Defaults()
	s.Mirrors = map[string]*config.Mirror{"npm-main": {Type: "npm"}, "go-main": {Type: "go"}}
	on := true
	s.Policy.ApproveOwnRequest = &on
	api, err := NewAPI(APIOptions{Store: st, Accounts: m, Audit: log, Settings: s, NodeID: "node-1", Alerts: al,
		Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = api.Close(context.Background()) })
	webs := map[auth.Port]*Web{}
	for _, port := range []auth.Port{auth.UserPort, auth.AdminPort} {
		if webs[port], err = NewWeb(m, WebOptions{Port: port, API: api}); err != nil {
			t.Fatal(err)
		}
	}
	id, err := m.CreateUser(context.Background(), operator("root"), auth.NewUser{Name: "alice", Role: auth.Admin,
		Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	alice := auth.Person{ID: id, Name: "alice", Role: auth.Admin}
	return webs, session(alice, auth.AdminPort), alice
}

// session returns a context with the session of p on port, as RequireSession leaves it.
func session(p auth.Person, port auth.Port) context.Context {
	addr := netip.MustParseAddr("192.0.2.1")
	return context.WithValue(WithClientAddress(context.Background(), addr), actorKey{},
		auth.PersonActor(p).From(auth.Origin{Port: port, Address: addr}))
}

func TestWebCaller(t *testing.T) {
	webs, ctx, alice := webChanges(t)
	admin := webs[auth.AdminPort]
	_, none := admin.Caller(context.Background())
	_, noAPI := (&Web{}).Caller(ctx)
	who, ok := admin.Caller(ctx)
	u, _ := webs[auth.UserPort].Caller(ctx)
	id, name, err := admin.api.Person(ctx, who)
	checks := []struct {
		name string
		ok   bool
	}{
		{"no caller without a session", !none},
		{"no caller without the API", !noAPI},
		{"the caller of a session", ok && who.port == AdminAPIPort && who.TokenID() == ""},
		{"the audit actor of a session", who.AuditActor() == audit.User(alice.ID)},
		{"the caller on the user port", u.port == UserAPIPort && u.authPort() == auth.UserPort},
		{"the person of a session", err == nil && id == alice.ID && name == "alice"},
		{"an admin has users.write", admin.api.Require(who, "users.write") == nil},
		{"an unchecked caller", codeOf(admin.api.Require(APICaller{}, "status.read")) == ProblemForbidden},
		{"the type of a mirror", admin.MirrorType("npm-main") == "npm" && admin.MirrorType("gone") == ""},
		{"no type without the API", (&Web{}).MirrorType("npm-main") == ""},
	}
	for _, c := range checks {
		if !c.ok {
			t.Error(c.name)
		}
	}
}

func TestWebForms(t *testing.T) {
	webs, ctx, _ := webChanges(t)
	admin := webs[auth.AdminPort]
	who, _ := admin.Caller(ctx)
	if _, err := sessionPerson(APICaller{}); codeOf(err) != ProblemForbidden {
		t.Errorf("no person: %v", err)
	}
	if got := admin.MirrorNames(); len(got) != 2 || got[0] != "go-main" || !admin.ApproveOwnRequest() {
		t.Errorf("mirrors %v, own approval %v", got, admin.ApproveOwnRequest())
	}
	if (&Web{}).MirrorNames() != nil || (&Web{}).ApproveOwnRequest() {
		t.Error("a web core without the API has mirrors or own approval")
	}
	f := admin.TokenForm(who, true)
	if !f.Pull || f.Max != 365*24*time.Hour || len(f.Mirrors) != 2 || !slices.Contains(f.Scopes, "audit.read") {
		t.Errorf("the form of a machine token: %+v", f)
	}
	if f := (&Web{}).TokenForm(APICaller{}, false); f.Pull || f.Scopes != nil {
		t.Errorf("the form of nobody: %+v", f)
	}
}

func TestWebMirrorForm(t *testing.T) {
	webs, _, _ := webChanges(t)
	if m := webs[auth.AdminPort].MirrorForm(); m.RepositoryPort != 6477 || m.IgnoreSettings || m.OpenRepository ||
		!slices.Contains(m.Types, "pacman") {
		t.Errorf("the mirror form: %+v", m)
	}
	if m := (&Web{}).MirrorForm(); m.RepositoryPort != 0 || len(m.Types) == 0 {
		t.Errorf("the mirror form without the API: %+v", m)
	}
}

func TestWebTokenChanges(t *testing.T) {
	webs, ctx, _ := webChanges(t)
	w := webs[auth.AdminPort]
	who, _ := w.Caller(ctx)
	tk, err := w.CreateToken(ctx, who, TokenRequest{Kind: "pull", Name: "laptop", Mirrors: []string{"npm-main"},
		Lifetime: 24 * time.Hour})
	if err != nil || tk.Secret.Reveal() == "" {
		t.Fatalf("CreateToken: %v", err)
	}
	if _, err := w.CreateToken(ctx, who, TokenRequest{Kind: "pull", Name: "x", Mirrors: []string{"gone"}}); codeOf(err) !=
		ProblemInvalidRequest {
		t.Errorf("an unknown mirror: %v", err)
	}
	if _, err := w.CreateToken(ctx, who, TokenRequest{Kind: "api", Name: "x", Scopes: []string{"audit.read"},
		Lifetime: 400 * 24 * time.Hour}); codeOf(err) != ProblemInvalidRequest ||
		!strings.Contains(err.Error(), "expires after 400d; at most 365d") {
		t.Errorf("a lifetime over the most: %v", err)
	}
	next, err := w.RotateToken(ctx, who, tk.ID)
	if err != nil || next.RotatedFrom != tk.ID {
		t.Fatalf("RotateToken: %+v %v", next, err)
	}
	if err := w.RevokeToken(ctx, who, next.ID); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if err := w.RevokeToken(ctx, who, "nothing"); codeOf(err) != ProblemNotFound {
		t.Errorf("revoke no token: %v", err)
	}
	own, err := w.OwnTokens(ctx, who)
	if err != nil || len(own) != 2 || own[0].ID != next.ID || own[0].State != TokenRevoked {
		t.Errorf("OwnTokens: %+v %v", own, err)
	}
}

func TestWebTokensWithoutPerson(t *testing.T) {
	webs, ctx, _ := webChanges(t)
	w := webs[auth.AdminPort]
	for name, err := range map[string]error{
		"own":    func() error { _, err := w.OwnTokens(ctx, APICaller{}); return err }(),
		"create": func() error { _, err := w.CreateToken(ctx, APICaller{}, TokenRequest{}); return err }(),
		"rotate": func() error { _, err := w.RotateToken(ctx, APICaller{}, "t1"); return err }(),
		"revoke": w.RevokeToken(ctx, APICaller{}, "t1"),
	} {
		if codeOf(err) != ProblemForbidden {
			t.Errorf("%s without a person: %v", name, err)
		}
	}
}

func TestWebAccountChanges(t *testing.T) {
	webs, ctx, alice := webChanges(t)
	w := webs[auth.AdminPort]
	who, _ := w.Caller(ctx)
	bob, err := w.AddUser(ctx, who, NewUser{Name: "bob", Role: "developer", Password: "a long password for bob"})
	if err != nil {
		t.Fatalf("AddUser: %v", err)
	}
	refusals := []struct {
		name string
		err  error
		code string
	}{
		{"a taken name", func() error {
			_, err := w.AddUser(ctx, who, NewUser{Name: "BOB", Role: "reader", Password: "a long password for bob"})
			return err
		}(), ProblemAlreadyExists},
		{"the break-glass name", func() error {
			_, err := w.AddUser(ctx, who, NewUser{Name: "break-glass", Role: "reader", Password: "a long password!!"})
			return err
		}(), ProblemInvalidRequest},
		{"an unknown role", func() error {
			_, err := w.AddUser(ctx, who, NewUser{Name: "carol", Role: "auditor", Password: "a long password!!"})
			return err
		}(), ProblemInvalidRequest},
		{"a short password", func() error {
			_, err := w.AddUser(ctx, who, NewUser{Name: "carol", Role: "reader", Password: "short"})
			return err
		}(), ProblemInvalidRequest},
		{"an unknown role for bob", w.SetUserRole(ctx, who, bob, "auditor"), ProblemInvalidRequest},
		{"the own role", w.SetUserRole(ctx, who, alice.ID, "reader"), ProblemForbidden},
		{"no user", w.SetUserDisabled(ctx, who, 99, true), ProblemNotFound},
	}
	for _, r := range refusals {
		if codeOf(r.err) != r.code {
			t.Errorf("%s: %v, want %s", r.name, r.err, r.code)
		}
	}
	if err := w.SetUserRole(ctx, who, bob, "reader"); err != nil {
		t.Errorf("SetUserRole: %v", err)
	}
	if err := w.SetUserDisabled(ctx, who, bob, true); err != nil {
		t.Errorf("SetUserDisabled: %v", err)
	}
	if err := w.SetOneTimePassword(ctx, who, bob, "another long password"); err != nil {
		t.Errorf("SetOneTimePassword: %v", err)
	}
	if n, err := w.EndUserSessions(ctx, who, bob); err != nil || n != 0 {
		t.Errorf("EndUserSessions: %d %v", n, err)
	}
	first, err := w.NewBreakGlass(ctx, who, false)
	if err != nil || first.Reveal() == "" {
		t.Fatalf("create the break-glass admin: %v", err)
	}
	if second, err := w.NewBreakGlass(ctx, who, true); err != nil || second.Reveal() == first.Reveal() {
		t.Errorf("rotate the break-glass secret: %v", err)
	}
	none := APICaller{}
	for name, err := range map[string]error{
		"add":      func() error { _, err := w.AddUser(ctx, none, NewUser{}); return err }(),
		"role":     w.SetUserRole(ctx, none, bob, "reader"),
		"disable":  w.SetUserDisabled(ctx, none, bob, true),
		"password": w.SetOneTimePassword(ctx, none, bob, "x"),
		"sessions": func() error { _, err := w.EndUserSessions(ctx, none, bob); return err }(),
		"secret":   func() error { _, err := w.NewBreakGlass(ctx, none, false); return err }(),
		"ack":      func() error { _, err := w.AcknowledgeAlerts(ctx, none, []string{"a"}, "x"); return err }(),
	} {
		if codeOf(err) != ProblemForbidden {
			t.Errorf("%s without a person: %v", name, err)
		}
	}
}

func TestWebAcknowledgeAlerts(t *testing.T) {
	webs, ctx, alice := webChanges(t)
	w := webs[auth.AdminPort]
	who, _ := w.Caller(ctx)
	got, err := w.AcknowledgeAlerts(ctx, who, []string{"nothing"}, "checked the log")
	if err != nil || len(got) != 1 || got[0].Refused != "not-found" {
		t.Errorf("an unknown alert: %+v %v", got, err)
	}
	if _, err := w.AcknowledgeAlerts(ctx, who, []string{"nothing"}, ""); codeOf(err) != ProblemInvalidRequest {
		t.Errorf("no note: %v", err)
	}
	if _, err := w.AcknowledgeAlerts(ctx, who, nil, "x"); codeOf(err) != ProblemInternal {
		t.Errorf("no alert: %v", err)
	}
	user, _ := webs[auth.UserPort].Caller(session(alice, auth.UserPort))
	if _, err := webs[auth.UserPort].AcknowledgeAlerts(ctx, user, []string{"a"}, "x"); codeOf(err) != ProblemForbidden {
		t.Errorf("on the user port: %v", err)
	}
	reader := APICaller{actor: auth.PersonActor(auth.Person{ID: 9, Name: "rita", Role: auth.Reader}),
		port: AdminAPIPort}
	if _, err := w.AcknowledgeAlerts(ctx, reader, []string{"a"}, "x"); codeOf(err) != ProblemForbidden {
		t.Errorf("a reader: %v", err)
	}
	if _, err := w.AcknowledgeAlerts(context.Background(), who, []string{"a"}, "x"); codeOf(err) != ProblemForbidden {
		t.Errorf("no client address: %v", err)
	}
	for err, want := range map[error]string{nil: "", alerts.ErrEnded: "ended", alerts.ErrMeasured: "measured",
		alerts.ErrOwnAction: "own-action", errors.New("other"): "refused"} {
		if got := ackRefusal(err); got != want {
			t.Errorf("ackRefusal(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestWebRefused(t *testing.T) {
	w := &Web{log: slog.New(slog.DiscardHandler)}
	tests := []struct {
		err  error
		code string
	}{
		{auth.ErrLastAdmin, ProblemWrongState},
		{auth.ErrPasswordRule, ProblemInvalidRequest},
		{auth.ErrUnavailable, ProblemAuthUnavailable},
		{errors.New("disk full"), ProblemInternal},
	}
	for _, tt := range tests {
		if got := w.refused("test", tt.err); codeOf(got) != tt.code {
			t.Errorf("refused(%v) = %v, want %s", tt.err, got, tt.code)
		}
	}
}
