// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"errors"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/tobias-nawa/mirror/internal/store"
)

// TestRandomFails checks that every call that needs random bytes fails, and writes nothing, when crypto/rand fails.
func TestRandomFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	other := f.user(t, "other", Developer)
	if _, err := f.m.CreateBreakGlass(f.ctx, f.root); err != nil {
		t.Fatal(err)
	}
	f.m.random = iotest.ErrReader(errors.New("no entropy"))
	f.m.params.Time = 2
	for name, fn := range map[string]func() error{
		"CreateUser": func() error {
			_, err := f.m.CreateUser(f.ctx, f.root, NewUser{Name: "x", Role: Reader, Password: strongPassword})
			return err
		},
		"CreateToken": func() error {
			_, err := f.m.CreateToken(f.ctx, dev, TokenRequest{Kind: PullToken, Name: "x"})
			return err
		},
		"ChangePassword":   func() error { return f.m.ChangePassword(f.ctx, dev, strongPassword, strongPassword+"!") },
		"RotateBreakGlass": func() error { _, err := f.m.RotateBreakGlass(f.ctx, f.root); return err },
		"ResetPassword":    func() error { return f.m.ResetPassword(f.ctx, f.root, other.ID, strongPassword) },
		"rehash at login":  func() error { _, err := f.login(UserPort, "dev", strongPassword); return err },
	} {
		if err := fn(); err == nil || !strings.Contains(err.Error(), "no entropy") {
			t.Errorf("%s: %v, want the error of crypto/rand", name, err)
		}
	}
	// The secret is read, and the salt of its hash is not.
	f.m.random = iotest.TimeoutReader(strings.NewReader(strings.Repeat("a", 64)))
	if _, err := f.m.RotateBreakGlass(f.ctx, f.root); err == nil {
		t.Error("RotateBreakGlass without a salt passed")
	}
	fresh := newFixture(t)
	fresh.m.random = iotest.ErrReader(errors.New("no entropy"))
	if _, err := fresh.m.CreateBreakGlass(fresh.ctx, fresh.root); err == nil {
		t.Error("CreateBreakGlass without random numbers passed")
	}
}

func TestDamagedHash(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error { return a.SetPasswordHash(f.ctx, dev.ID, "$damaged", false) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.login(UserPort, "dev", strongPassword); !errors.Is(err, errHashFormat) {
		t.Errorf("Login with a damaged hash: %v", err)
	}
	if err := f.m.ChangePassword(f.ctx, PersonActor(dev), strongPassword, strongPassword+"!"); !errors.Is(err,
		errHashFormat) {
		t.Errorf("ChangePassword with a damaged hash: %v", err)
	}
}

func TestBreakGlassRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	sec := PersonActor(f.user(t, "sec", SecurityAdmin))
	if _, err := f.m.RotateBreakGlass(f.ctx, sec); !errors.Is(err, ErrForbidden) {
		t.Errorf("security admin rotates the break-glass secret: %v", err)
	}
	// A local user that took the name before the rule existed is not the break-glass admin.
	err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
		_, err := a.CreateUser(f.ctx, store.User{Name: breakGlassName, Role: string(Admin), Kind: store.UserLocal,
			PasswordHash: "$x", CreatedAt: f.clock.t})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.RotateBreakGlass(f.ctx, f.root); err == nil || !strings.Contains(err.Error(), "is not") {
		t.Errorf("rotate a local user named break-glass: %v", err)
	}
	if _, err := NewManager(f.st, Settings{}, f.rec); err == nil {
		t.Error("a manager with empty settings")
	}
}

func TestBreakGlassChangesNoPassword(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	secret, err := f.m.CreateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.login(AdminPort, breakGlassName, secret.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.m.ChangePassword(f.ctx, PersonActor(p), secret.Reveal(), strongPassword); err == nil {
		t.Error("the break-glass admin picked a password")
	}
}

// TestDisableRevokesTokens checks that disabling a user revokes every token of the user, and that enabling the user
// again restores none.
func TestDisableRevokesTokens(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	tokens := []IssuedToken{
		f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken}),
		f.token(t, PersonActor(dev), TokenRequest{Kind: APIToken, Name: "ci", Scopes: []Scope{PackagesRead}}),
	}
	other := f.token(t, PersonActor(f.user(t, "other", Developer)), TokenRequest{Kind: PullToken})
	if err := f.m.SetDisabled(f.ctx, f.root, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	// The session of the disabled user ended; a stale actor still cannot create or rotate a token.
	_, err := f.m.CreateToken(f.ctx, PersonActor(dev), TokenRequest{Kind: PullToken, Name: "new"})
	if !errors.Is(err, ErrForbidden) {
		t.Errorf("token of a disabled owner: %v", err)
	}
	if _, err := f.m.RotateToken(f.ctx, PersonActor(dev), tokens[0].ID); err == nil {
		t.Error("rotation by a disabled owner")
	}
	if err := f.m.SetDisabled(f.ctx, f.root, dev.ID, false); err != nil {
		t.Fatal(err)
	}
	for _, tk := range tokens {
		var ended *EndedError
		if _, err := f.m.Authenticate(f.ctx, tk.Secret.Reveal()); !errors.As(err, &ended) || ended.End != Revoked {
			t.Errorf("token %s after disable and enable: %v, want revoked", tk.Name, err)
		}
	}
	if _, err := f.m.Authenticate(f.ctx, other.Secret.Reveal()); err != nil {
		t.Errorf("the token of another user: %v", err)
	}
}
