// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

func TestCreateUser(t *testing.T) {
	f := newFixture(t)
	admin := PersonActor(f.user(t, "admin", Admin))
	sec := PersonActor(f.user(t, "sec", SecurityAdmin))
	tk := f.token(t, admin, TokenRequest{Kind: APIToken, Port: AdminPort, Scopes: []Scope{StatusRead}})
	tokActor, err := f.m.Authenticate(f.ctx, tk.Secret.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.CreateUser(f.ctx, admin, NewUser{Name: "dev", Role: Developer, Password: strongPassword}); err != nil {
		t.Errorf("admin creates a user: %v", err)
	}
	for _, c := range []struct {
		name string
		by   Actor
		u    NewUser
		want string
	}{
		{"security admin", sec, NewUser{Name: "x", Role: Reader, Password: strongPassword}, "needs users.write"},
		{"token", tokActor, NewUser{Name: "x", Role: Reader, Password: strongPassword}, "needs users.write"},
		{"bad name", admin, NewUser{Name: "a b", Role: Reader, Password: strongPassword}, "name"},
		{"break-glass name", admin, NewUser{Name: "Break-Glass", Role: Admin, Password: strongPassword}, "kept"},
		{"unknown role", admin, NewUser{Name: "x", Role: "root", Password: strongPassword}, "unknown role"},
		{"short password", admin, NewUser{Name: "x", Role: Reader, Password: "short"}, "at least 15"},
		{"name in other case", admin, NewUser{Name: "DEV", Role: Reader, Password: strongPassword}, "UNIQUE"},
	} {
		_, err := f.m.CreateUser(f.ctx, c.by, c.u)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
	u, err := f.st.UserByName(f.ctx, "dev")
	if err != nil || !strings.HasPrefix(string(u.PasswordHash), "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Errorf("stored user = %+v, %v", u, err)
	}
}

func TestLogin(t *testing.T) {
	f := newFixture(t)
	f.user(t, "reader", Reader)
	sec := f.user(t, "sec", SecurityAdmin)
	f.user(t, "gone", Developer)
	gone, _ := f.st.UserByName(f.ctx, "gone")
	if err := f.m.SetDisabled(f.ctx, f.root, gone.ID, true); err != nil {
		t.Fatal(err)
	}
	createOIDC(t, f, "carol")
	p, err := f.m.Login(f.ctx, Origin{Port: AdminPort}, "SEC", strongPassword)
	if err != nil || p.ID != sec.ID || p.Role != SecurityAdmin {
		t.Errorf("login = %+v, %v", p, err)
	}
	if _, err := f.m.Login(f.ctx, Origin{Port: UserPort}, "reader", strongPassword); err != nil {
		t.Errorf("reader on the user port: %v", err)
	}
	for _, c := range []struct {
		name, user, pw string
		port           Port
		want           error
	}{
		{"wrong password", "reader", strongPassword + "!", UserPort, ErrUnauthenticated},
		{"unknown user", "nobody", strongPassword, UserPort, ErrUnauthenticated},
		{"disabled user", "gone", strongPassword, UserPort, ErrUnauthenticated},
		{"OIDC user", "carol", strongPassword, UserPort, ErrUnauthenticated},
		{"reader on the admin port", "reader", strongPassword, AdminPort, ErrForbidden},
		{"repository port", "reader", strongPassword, RepositoryPort, ErrForbidden},
	} {
		if _, err := f.m.Login(f.ctx, Origin{Port: c.port}, c.user, c.pw); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	f.m.set.LocalAccounts = false
	if _, err := f.m.Login(f.ctx, Origin{Port: UserPort}, "reader", strongPassword); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("local account while local accounts are off: %v", err)
	}
}

func createOIDC(t *testing.T, f *fixture, name string) int64 {
	t.Helper()
	var id int64
	err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
		var err error
		id, err = a.CreateUser(f.ctx, store.User{Name: name, Role: string(Admin), Kind: store.UserOIDC,
			OIDCIssuer: "https://id.example", OIDCSubject: name, CreatedAt: f.clock.t})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestRehashOnLogin changes the values of the hash and checks that the next successful login stores a new hash,
// and that a failed login does not.
func TestRehashOnLogin(t *testing.T) {
	f := newFixture(t)
	f.user(t, "dev", Developer)
	f.m.params.Time = 2
	if _, err := f.m.Login(f.ctx, Origin{Port: UserPort}, "dev", "wrong password, long enough"); err == nil {
		t.Fatal("wrong password passed")
	}
	if u, _ := f.st.UserByName(f.ctx, "dev"); !strings.Contains(string(u.PasswordHash), "t=1,") {
		t.Error("a failed login changed the hash")
	}
	if _, err := f.m.Login(f.ctx, Origin{Port: UserPort}, "dev", strongPassword); err != nil {
		t.Fatal(err)
	}
	u, err := f.st.UserByName(f.ctx, "dev")
	if err != nil || !strings.Contains(string(u.PasswordHash), "m=64,t=2,p=1") {
		t.Errorf("hash after the login: %v", err)
	}
	if _, err := f.m.Login(f.ctx, Origin{Port: UserPort}, "dev", strongPassword); err != nil {
		t.Errorf("login with the new hash: %v", err)
	}
	// A hash changed between the check and the rehash stays as it is.
	if err := f.m.rehash(f.ctx, f.root, store.User{ID: u.ID, PasswordHash: "$old"}, strongPassword); err != nil {
		t.Fatal(err)
	}
	if again, _ := f.st.UserByName(f.ctx, "dev"); again.PasswordHash != u.PasswordHash {
		t.Error("rehash overwrote a hash that changed")
	}
}

func TestBreakGlass(t *testing.T) {
	f := newFixture(t)
	sec := PersonActor(f.user(t, "sec", SecurityAdmin))
	if _, err := f.m.CreateBreakGlass(f.ctx, sec); !errors.Is(err, ErrForbidden) {
		t.Errorf("security admin creates the break-glass admin: %v", err)
	}
	if _, err := f.m.RotateBreakGlass(f.ctx, f.root); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("rotate a missing break-glass admin: %v", err)
	}
	secret, err := f.m.CreateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret.Reveal(), "mirror_breakglass_") || len(secret.Reveal()) != 18+64 {
		t.Errorf("secret has the form %d", len(secret.Reveal()))
	}
	if _, err := f.m.CreateBreakGlass(f.ctx, f.root); err == nil {
		t.Error("a second break-glass admin")
	}
	p, err := f.m.Login(f.ctx, Origin{Port: AdminPort}, "break-glass", secret.Reveal())
	if err != nil || !p.BreakGlass || p.Role != Admin {
		t.Errorf("break-glass login = %+v, %v", p, err)
	}
	if _, err := f.m.Login(f.ctx, Origin{Port: UserPort}, "break-glass", secret.Reveal()); !errors.Is(err, ErrForbidden) {
		t.Errorf("break-glass on the user port: %v", err)
	}
	if err := f.m.SetRole(f.ctx, f.root, p.ID, Reader); err == nil || !strings.Contains(err.Error(), "keeps") {
		t.Errorf("lower the role of the break-glass admin: %v", err)
	}
}

func TestRotateBreakGlass(t *testing.T) {
	f := newFixture(t)
	secret, err := f.m.CreateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	f.m.set.LocalAccounts = false
	if _, err := f.m.Login(f.ctx, Origin{Port: AdminPort}, "break-glass", secret.Reveal()); err != nil {
		t.Errorf("break-glass while local accounts are off: %v", err)
	}
	next, err := f.m.RotateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Login(f.ctx, Origin{Port: AdminPort}, "break-glass", secret.Reveal()); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("old break-glass secret: %v", err)
	}
	if _, err := f.m.Login(f.ctx, Origin{Port: AdminPort}, "break-glass", next.Reveal()); err != nil {
		t.Errorf("new break-glass secret: %v", err)
	}
}

func TestLastAdmin(t *testing.T) {
	f := newFixture(t)
	alice := f.user(t, "alice", Admin)
	bob := f.user(t, "bob", Admin)
	if err := f.m.SetRole(f.ctx, PersonActor(alice), alice.ID, Reader); !errors.Is(err, ErrForbidden) {
		t.Errorf("own role: %v", err)
	}
	if err := f.m.SetDisabled(f.ctx, PersonActor(alice), bob.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := f.m.SetDisabled(f.ctx, PersonActor(bob), bob.ID, false); !errors.Is(err, ErrForbidden) {
		t.Errorf("own enable: %v", err)
	}
	for _, c := range []struct {
		name string
		fn   func() error
	}{
		{"disable", func() error { return f.m.SetDisabled(f.ctx, f.root, alice.ID, true) }},
		{"lower role", func() error { return f.m.SetRole(f.ctx, f.root, alice.ID, SecurityAdmin) }},
	} {
		if err := c.fn(); !errors.Is(err, ErrLastAdmin) {
			t.Errorf("%s the last admin: %v", c.name, err)
		}
	}
	if err := f.m.SetDisabled(f.ctx, f.root, bob.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := f.m.SetRole(f.ctx, PersonActor(bob), alice.ID, Developer); err != nil {
		t.Errorf("lower the role of one of two admins: %v", err)
	}
	if err := f.m.SetRole(f.ctx, f.root, alice.ID, Admin); err != nil {
		t.Errorf("raise a role: %v", err)
	}
	if err := f.m.SetDisabled(f.ctx, f.root, alice.ID, true); err != nil {
		t.Errorf("disable one of two admins: %v", err)
	}
}

func TestUserChangesRefused(t *testing.T) {
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	carol := createOIDC(t, f, "carol")
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"developer sets a role", f.m.SetRole(f.ctx, PersonActor(dev), carol, Reader), "needs users.write"},
		{"developer disables", f.m.SetDisabled(f.ctx, PersonActor(dev), carol, true), "needs users.write"},
		{"unknown role", f.m.SetRole(f.ctx, f.root, dev.ID, "root"), "unknown role"},
		{"OIDC role", f.m.SetRole(f.ctx, f.root, carol, Reader), "OIDC"},
		{"unknown user role", f.m.SetRole(f.ctx, f.root, 99, Reader), "not found"},
		{"unknown user disable", f.m.SetDisabled(f.ctx, f.root, 99, true), "not found"},
	} {
		if c.err == nil || !strings.Contains(c.err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, c.err, c.want)
		}
	}
}

// TestPersonalTokenFollowsOwner checks that a personal token stops working when its owner is disabled.
func TestPersonalTokenFollowsOwner(t *testing.T) {
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	tk := f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken})
	if err := f.m.SetDisabled(f.ctx, f.root, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Authenticate(f.ctx, tk.Secret.Reveal()); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("token of a disabled owner: %v", err)
	}
}

func TestChangePassword(t *testing.T) {
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	next := "another long passphrase here"
	for _, c := range []struct {
		name     string
		by       Actor
		cur, new string
		want     string
	}{
		{"operator", f.root, strongPassword, next, "logged-in person"},
		{"wrong current", dev, "wrong password, long enough", next, "not authenticated"},
		{"short new", dev, strongPassword, "short", "at least 15"},
		{"unknown user", PersonActor(Person{ID: 99, Name: "x"}), strongPassword, next, "not found"},
	} {
		err := f.m.ChangePassword(f.ctx, c.by, c.cur, c.new)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
	if err := f.m.ChangePassword(f.ctx, dev, strongPassword, next); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Login(f.ctx, Origin{Port: UserPort}, "dev", strongPassword); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("old password: %v", err)
	}
	if _, err := f.m.Login(f.ctx, Origin{Port: UserPort}, "dev", next); err != nil {
		t.Errorf("new password: %v", err)
	}
}

func TestSettings(t *testing.T) {
	if _, err := NewManager(nil, DefaultSettings(), &recorder{}); err == nil {
		t.Error("a manager without a store")
	}
	for _, c := range []struct {
		name string
		edit func(*Settings)
	}{
		{"max expiry 0", func(s *Settings) { s.TokenMaxExpiry = 0 }},
		{"max expiry over a year", func(s *Settings) { s.TokenMaxExpiry = 366 * day }},
		{"expiry over max", func(s *Settings) { s.TokenExpiry = 400 * day }},
		{"expiry under a day", func(s *Settings) { s.TokenExpiry = time.Hour }},
		{"negative overlap", func(s *Settings) { s.TokenRotationOverlap = -time.Second }},
		{"overlap over 7 days", func(s *Settings) { s.TokenRotationOverlap = 8 * day }},
		{"password minimum 14", func(s *Settings) { s.PasswordMinLength = 14 }},
		{"password minimum 129", func(s *Settings) { s.PasswordMinLength = 129 }},
	} {
		s := DefaultSettings()
		c.edit(&s)
		if err := s.check(); err == nil {
			t.Errorf("%s passed", c.name)
		}
	}
	if err := DefaultSettings().check(); err != nil {
		t.Errorf("defaults: %v", err)
	}
}

// TestStoreClosed checks that every call fails when the database cannot be read, and that a credential check then
// gives ErrUnavailable and never a pass.
func TestStoreClosed(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "data", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, DefaultSettings(), &recorder{})
	if err != nil {
		t.Fatal(err)
	}
	m.params, m.floor = fastParams, fastParams
	f := &fixture{m: m, st: st, ctx: context.Background(), root: LocalActor("root")}
	dev := f.user(t, "dev", Developer)
	tk := f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Authenticate(f.ctx, tk.Secret.Reveal()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Authenticate: %v, want ErrUnavailable", err)
	}
	if _, err := m.Login(f.ctx, Origin{Port: UserPort}, "dev", strongPassword); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Login: %v, want ErrUnavailable", err)
	}
	for name, fn := range map[string]func() error{
		"CreateUser": func() error {
			_, err := m.CreateUser(f.ctx, f.root, NewUser{Name: "x", Role: Reader, Password: strongPassword})
			return err
		},
		"SetRole":          func() error { return m.SetRole(f.ctx, f.root, dev.ID, Reader) },
		"ResetPassword":    func() error { return m.ResetPassword(f.ctx, f.root, dev.ID, strongPassword) },
		"SetDisabled":      func() error { return m.SetDisabled(f.ctx, f.root, dev.ID, true) },
		"ChangePassword":   func() error { return m.ChangePassword(f.ctx, PersonActor(dev), strongPassword, strongPassword) },
		"RevokeToken":      func() error { return m.RevokeToken(f.ctx, PersonActor(dev), tk.ID) },
		"RotateToken":      func() error { _, err := m.RotateToken(f.ctx, PersonActor(dev), tk.ID); return err },
		"RotateBreakGlass": func() error { _, err := m.RotateBreakGlass(f.ctx, f.root); return err },
		"CreateBreakGlass": func() error { _, err := m.CreateBreakGlass(f.ctx, f.root); return err },
		"CreateToken": func() error {
			_, err := m.CreateToken(f.ctx, PersonActor(dev), TokenRequest{Kind: PullToken, Name: "x"})
			return err
		},
	} {
		if err := fn(); err == nil {
			t.Errorf("%s on a closed store passed", name)
		}
	}
}
