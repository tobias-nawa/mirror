// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestAuthenticateDatabaseFails checks that a database that fails while a token is checked refuses the request as
// unavailable, never as a wrong credential and never as a success.
func TestAuthenticateDatabaseFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	tk := f.token(t, dev, TokenRequest{Kind: PullToken, Mirrors: []string{"npm"}})
	sweep(t, "Authenticate", func(ctx context.Context) error {
		_, err := f.m.Authenticate(ctx, tk.Secret.Reveal())
		if err != nil && !errors.Is(err, ErrUnavailable) {
			t.Errorf("Authenticate with a failing database: %v, want ErrUnavailable", err)
		}
		return err
	})
}

// TestTokenWritesAtomic checks that a token write that fails at any step leaves nothing behind: the next run finds
// the state from before, so it succeeds once and only once.
func TestTokenWritesAtomic(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	sweep(t, "CreateToken", func(ctx context.Context) error {
		_, err := f.m.CreateToken(ctx, dev, TokenRequest{Kind: PullToken, Name: "laptop", Mirrors: []string{"npm"}})
		return err
	})
	if all, err := f.st.Tokens(f.ctx); err != nil || len(all) != 1 {
		t.Fatalf("tokens after the sweep of CreateToken: %d, %v; want 1", len(all), err)
	}
	old := f.token(t, dev, TokenRequest{Kind: PullToken})
	var next IssuedToken
	sweep(t, "RotateToken", func(ctx context.Context) error {
		var err error
		next, err = f.m.RotateToken(ctx, dev, old.ID)
		return err
	})
	f.clock.advance(time.Minute)
	// A revocation that a failed run had written would make the next run report ErrRevoked.
	sweep(t, "RevokeToken", func(ctx context.Context) error { return f.m.RevokeToken(ctx, dev, next.ID) })
	wantEnd(t, f, next, Revoked)
	wantEnd(t, f, old, Revoked)
}

// TestUserWritesAtomic checks the same for the writes of users.
func TestUserWritesAtomic(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	admin := PersonActor(f.user(t, "admin", Admin))
	f.user(t, "other", Admin)
	var dev Person
	sweep(t, "CreateUser", func(ctx context.Context) error {
		id, err := f.m.CreateUser(ctx, f.root, NewUser{Name: "dev", Role: Developer, Password: strongPassword})
		dev = Person{ID: id, Name: "dev", Role: Developer}
		return err
	})
	next := "another long passphrase here"
	// A change that a failed run had written would make the check of the current password fail in every later run.
	sweep(t, "ChangePassword", func(ctx context.Context) error {
		return f.m.ChangePassword(ctx, PersonActor(dev), strongPassword, next)
	})
	tk := f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken})
	sweep(t, "ResetPassword", func(ctx context.Context) error {
		return f.m.ResetPassword(ctx, admin, dev.ID, strongPassword)
	})
	f.m.params.Time = 2
	sweep(t, "Login with a rehash", func(ctx context.Context) error {
		_, _, err := f.m.Login(ctx, Origin{Port: UserPort, Address: testAddr}, "dev", strongPassword)
		return err
	})
	sweep(t, "SetRole", func(ctx context.Context) error { return f.m.SetRole(ctx, f.root, dev.ID, Reader) })
	sweep(t, "SetDisabled", func(ctx context.Context) error { return f.m.SetDisabled(ctx, f.root, dev.ID, true) })
	u, err := f.st.User(f.ctx, dev.ID)
	if err != nil || u.Role != string(Reader) || !u.Disabled || !u.MustChangePassword {
		t.Errorf("user after the sweeps: %+v, %v", u, err)
	}
	wantEnd(t, f, tk, Revoked)
	sweep(t, "SetRole of an admin", func(ctx context.Context) error {
		return f.m.SetRole(ctx, f.root, admin.person.ID, Developer)
	})
}

// TestBreakGlassWritesAtomic checks the same for the break-glass admin: only the secret of the run that succeeded
// logs in.
func TestBreakGlassWritesAtomic(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.user(t, "admin", Admin)
	var secret Secret
	sweep(t, "CreateBreakGlass", func(ctx context.Context) error {
		var err error
		secret, err = f.m.CreateBreakGlass(ctx, f.root)
		return err
	})
	first := secret
	sweep(t, "RotateBreakGlass", func(ctx context.Context) error {
		var err error
		secret, err = f.m.RotateBreakGlass(ctx, f.root)
		return err
	})
	if _, err := f.login(AdminPort, breakGlassName, secret.Reveal()); err != nil {
		t.Errorf("login with the new secret: %v", err)
	}
	if _, err := f.login(AdminPort, breakGlassName, first.Reveal()); err == nil {
		t.Error("login with the secret before the rotation")
	}
}
