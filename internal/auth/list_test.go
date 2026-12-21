// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

func TestListTokens(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// The developer comes first: a user created while an admin exists must change the password before a token.
	dev := f.user(t, "dev", Developer)
	admin := PersonActor(f.user(t, "admin", Admin))
	active := f.token(t, f.root, TokenRequest{Kind: PullToken, Machine: true, Name: "ci", Mirrors: []string{"npm"}})
	personal := f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken, Name: "laptop", Port: UserPort})
	gone := f.token(t, f.root, TokenRequest{Kind: APIToken, Machine: true, Name: "siem",
		Scopes: []Scope{AuditRead}})
	short := f.token(t, f.root, TokenRequest{Kind: PullToken, Machine: true, Name: "short", Lifetime: day})
	if err := f.m.RevokeToken(f.ctx, f.root, gone.ID); err != nil {
		t.Fatal(err)
	}
	next := rotate(t, f, active.ID)
	f.clock.advance(2 * day)

	for _, by := range []Actor{f.root, admin} {
		list, err := f.m.ListTokens(f.ctx, by)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]TokenState{active.ID: TokenRotated, personal.ID: TokenActive, gone.ID: TokenRevoked,
			short.ID: TokenExpired, next.ID: TokenActive}
		got := byID(t, list, want)
		if lt := got[personal.ID]; lt.OwnerID != dev.ID || lt.CreatedBy != userRef(dev.ID) {
			t.Errorf("personal token = %+v", lt)
		}
		if lt := got[next.ID]; lt.RotatedFrom != active.ID || lt.CreatedBy != "local:root" || lt.Mirrors[0] != "npm" {
			t.Errorf("successor = %+v", lt)
		}
	}

	dv := PersonActor(dev)
	if _, err := f.m.ListTokens(f.ctx, dv); !errors.Is(err, ErrForbidden) {
		t.Errorf("a developer lists every token: %v", err)
	}
}

// rotate rotates token id as the operator and checks what the rotation returns.
func rotate(t *testing.T, f *fixture, id string) IssuedToken {
	t.Helper()
	next, err := f.m.RotateToken(f.ctx, f.root, id)
	if err != nil {
		t.Fatal(err)
	}
	if next.RotatedFrom != id || !next.OldWorksUntil.Equal(f.clock.t.Add(24*time.Hour)) ||
		next.Kind != PullToken || len(next.Scopes) != 1 || next.Mirrors[0] != "npm" {
		t.Errorf("rotation = %+v", next)
	}
	return next
}

// byID returns the tokens of list by id and checks that their states are those of want, and that no other token is
// in the list.
func byID(t *testing.T, list []ListedToken, want map[string]TokenState) map[string]ListedToken {
	t.Helper()
	if len(list) != len(want) {
		t.Fatalf("list has %d tokens, want %d", len(list), len(want))
	}
	got := map[string]ListedToken{}
	for _, lt := range list {
		got[lt.ID] = lt
		if lt.State != want[lt.ID] {
			t.Errorf("token %s: state %s, want %s", lt.Name, lt.State, want[lt.ID])
		}
	}
	return got
}

func TestStateOf(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	later := now.Add(time.Hour)
	for _, c := range []struct {
		tok  store.Token
		want TokenState
	}{
		{store.Token{ExpiresAt: later}, TokenActive},
		{store.Token{ExpiresAt: now}, TokenExpired},
		{store.Token{ExpiresAt: now, ReplacedBy: "x"}, TokenRotated},
		{store.Token{ExpiresAt: later, ReplacedBy: "x", RevokedAt: now}, TokenRevoked},
	} {
		if got := StateOf(c.tok, now); got != c.want {
			t.Errorf("StateOf(%+v) = %s, want %s", c.tok, got, c.want)
		}
	}
}

func TestInvalidInput(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for name, req := range map[string]TokenRequest{
		"name":     {Kind: PullToken, Machine: true, Name: "a b"},
		"kind":     {Kind: "ssh", Machine: true, Name: "x"},
		"scope":    {Kind: APIToken, Machine: true, Name: "x", Scopes: []Scope{"root"}},
		"mirror":   {Kind: PullToken, Machine: true, Name: "x", Mirrors: []string{"A"}},
		"lifetime": {Kind: PullToken, Machine: true, Name: "x", Lifetime: 400 * day},
	} {
		if _, err := f.m.CreateToken(f.ctx, f.root, req); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrForbidden) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	var le *LifetimeError
	_, err := f.m.CreateToken(f.ctx, f.root, TokenRequest{Kind: PullToken, Machine: true, Name: "x",
		Lifetime: 400 * day})
	if !errors.As(err, &le) || le.Lifetime != 400*day || le.Max != 365*day || le.Name != "x" ||
		strings.Contains(err.Error(), "h0m0s") {
		t.Errorf("a lifetime over the limit: %v", err)
	}
	tk := f.token(t, f.root, TokenRequest{Kind: PullToken, Machine: true, Lifetime: day})
	f.clock.advance(2 * day)
	if _, err := f.m.RotateToken(f.ctx, f.root, tk.ID); !errors.Is(err, ErrInvalid) {
		t.Errorf("rotate an expired token: %v", err)
	}
}
