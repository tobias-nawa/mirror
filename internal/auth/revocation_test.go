// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// wantEnd checks that tk is refused with an *EndedError of end.
func wantEnd(t *testing.T, f *fixture, tk IssuedToken, end End) {
	t.Helper()
	var ended *EndedError
	if _, err := f.m.Authenticate(f.ctx, tk.Secret.Reveal()); !errors.As(err, &ended) || ended.End != end {
		t.Errorf("token %s: %v, want end %d", tk.ID, err, end)
	}
}

// TestRevokedAfterClockStepBack checks that a revocation is in effect at once, also when the clock of the node
// stepped back after it and the revocation time lies in the future.
func TestRevokedAfterClockStepBack(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	tk := f.token(t, dev, TokenRequest{Kind: PullToken})
	f.clock.advance(time.Hour)
	if err := f.m.RevokeToken(f.ctx, dev, tk.ID); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(-30 * time.Minute)
	wantEnd(t, f, tk, Revoked)
}

func TestBreakGlassCreatesNoToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	admin := PersonActor(f.user(t, "admin", Admin))
	machine := f.token(t, admin, TokenRequest{Kind: PullToken, Machine: true})
	secret, err := f.m.CreateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.login(AdminPort, breakGlassName, secret.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	glass := PersonActor(p)
	for _, req := range []TokenRequest{
		{Kind: APIToken, Name: "x", Scopes: []Scope{MirrorsWrite}, Port: AdminPort},
		{Kind: PullToken, Name: "y", Machine: true},
	} {
		if _, err := f.m.CreateToken(f.ctx, glass, req); !errors.Is(err, ErrForbidden) {
			t.Errorf("break-glass token %s: %v, want ErrForbidden", req.Name, err)
		}
	}
	if _, err := f.m.RotateToken(f.ctx, glass, machine.ID); !errors.Is(err, ErrForbidden) {
		t.Errorf("break-glass rotation: %v, want ErrForbidden", err)
	}
}

// TestRevokeEndsRotationChain checks that revoking a token also revokes the tokens before it that still work in
// the overlap of their rotation, and leaves one past its overlap as it is.
func TestRevokeEndsRotationChain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	chain := []IssuedToken{f.token(t, dev, TokenRequest{Kind: PullToken})}
	for _, wait := range []time.Duration{time.Minute, f.m.set.TokenRotationOverlap + time.Minute, time.Minute} {
		f.clock.advance(wait)
		next, err := f.m.RotateToken(f.ctx, dev, chain[len(chain)-1].ID)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, next)
	}
	f.clock.advance(time.Minute)
	if err := f.m.RevokeToken(f.ctx, dev, chain[len(chain)-1].ID); err != nil {
		t.Fatal(err)
	}
	wantEnd(t, f, chain[0], Rotated)
	for _, tk := range chain[1:] {
		wantEnd(t, f, tk, Revoked)
	}
}

// TestMustChangePasswordCreatesNoToken checks that a user whose password an admin set creates and rotates no token
// until the user changed it.
func TestMustChangePasswordCreatesNoToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	admin := PersonActor(f.user(t, "admin", Admin))
	p := f.user(t, "dev", Developer)
	dev := PersonActor(p)
	_, err := f.m.CreateToken(f.ctx, dev, TokenRequest{Kind: PullToken, Name: "a"})
	if !errors.Is(err, ErrForbidden) {
		t.Errorf("token before the own change: %v, want ErrForbidden", err)
	}
	if err := f.m.ChangePassword(f.ctx, dev, strongPassword, "another long passphrase here"); err != nil {
		t.Fatal(err)
	}
	tk := f.token(t, dev, TokenRequest{Kind: PullToken})
	if err := f.m.ResetPassword(f.ctx, admin, p.ID, strongPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.RotateToken(f.ctx, dev, tk.ID); !errors.Is(err, ErrForbidden) {
		t.Errorf("rotation after a reset: %v, want ErrForbidden", err)
	}
}

// TestDisabledOwnerWithoutRevocation checks that a token whose owner is disabled is refused even when the
// revocation of the tokens is missing, as for a user that a direct write to the store disabled.
func TestDisabledOwnerWithoutRevocation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	tk := f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken})
	err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error { return a.SetUserDisabled(f.ctx, dev.ID, true) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Authenticate(f.ctx, tk.Secret.Reveal()); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("token of a disabled owner: %v, want ErrUnauthenticated", err)
	}
}
