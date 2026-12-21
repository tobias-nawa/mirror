// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"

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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
