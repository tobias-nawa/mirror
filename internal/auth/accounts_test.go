// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"errors"
	"strings"
	"testing"
)

// TestBreakGlassIsNotTheLastAdmin checks that the break-glass admin does not count for the last-admin rule: at least
// one enabled ordinary admin stays.
func TestBreakGlassIsNotTheLastAdmin(t *testing.T) {
	f := newFixture(t)
	alice := f.user(t, "alice", Admin)
	if _, err := f.m.CreateBreakGlass(f.ctx, f.root); err != nil {
		t.Fatal(err)
	}
	if err := f.m.SetDisabled(f.ctx, f.root, alice.ID, true); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable the only ordinary admin next to the break-glass admin: %v", err)
	}
	if err := f.m.SetRole(f.ctx, f.root, alice.ID, SecurityAdmin); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("lower the only ordinary admin next to the break-glass admin: %v", err)
	}
	glass, err := f.st.UserByName(f.ctx, breakGlassName)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.m.SetDisabled(f.ctx, f.root, glass.ID, true); err != nil {
		t.Errorf("disable the break-glass admin: %v", err)
	}
}

func TestTokenMirrors(t *testing.T) {
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	tk := f.token(t, dev, TokenRequest{Kind: PullToken, Mirrors: []string{"pypi-main", "npm-main"}})
	a, err := f.m.Authenticate(f.ctx, tk.Secret.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		mirror string
		ok     bool
	}{{"npm-main", true}, {"pypi-main", true}, {"cargo-main", false}, {"", false}} {
		if got := Allow(a, Pull, c.mirror) == nil; got != c.ok {
			t.Errorf("pull on %q: %v, want %v", c.mirror, got, c.ok)
		}
	}
	for _, c := range []struct {
		name string
		req  TokenRequest
		want string
	}{
		{"API token with mirrors", TokenRequest{Kind: APIToken, Port: AdminPort, Scopes: []Scope{PackagesRead},
			Mirrors: []string{"npm-main"}}, "only a pull token"},
		{"bad mirror name", TokenRequest{Kind: PullToken, Mirrors: []string{"npm-"}}, "not a mirror name"},
		{"upper case", TokenRequest{Kind: PullToken, Mirrors: []string{"NPM"}}, "not a mirror name"},
		{"too long", TokenRequest{Kind: PullToken, Mirrors: []string{strings.Repeat("a", 64)}}, "not a mirror name"},
		{"twice", TokenRequest{Kind: PullToken, Mirrors: []string{"npm-main", "npm-main"}}, "twice"},
	} {
		c.req.Name = "ci-runner-1"
		if _, err := f.m.CreateToken(f.ctx, dev, c.req); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
}

func TestAlertsWriteToken(t *testing.T) {
	f := newFixture(t)
	admin := PersonActor(f.user(t, "admin", Admin))
	tk := f.token(t, admin, TokenRequest{Kind: APIToken, Machine: true, Scopes: []Scope{AlertsWrite}})
	a, err := f.m.Authenticate(f.ctx, tk.Secret.Reveal())
	if err != nil || Allow(a, AlertsWrite, "") != nil {
		t.Errorf("a machine token with alerts.write: %v", err)
	}
}

// TestMustChangePassword checks the mark of a password that an admin set: the first admin keeps its own password,
// every later user and every reset gets the mark, and the user's own change clears it.
func TestMustChangePassword(t *testing.T) {
	f := newFixture(t)
	first := f.user(t, "first", Admin)
	dev := f.user(t, "dev", Developer)
	for _, c := range []struct {
		name string
		want bool
	}{{"first", false}, {"dev", true}} {
		p, err := f.m.Login(f.ctx, UserPort, c.name, strongPassword)
		if err != nil || p.MustChangePassword != c.want {
			t.Errorf("login of %s: must change %v, %v; want %v", c.name, p.MustChangePassword, err, c.want)
		}
	}
	next := "another long passphrase here"
	if err := f.m.ChangePassword(f.ctx, PersonActor(dev), strongPassword, next); err != nil {
		t.Fatal(err)
	}
	if p, err := f.m.Login(f.ctx, UserPort, "dev", next); err != nil || p.MustChangePassword {
		t.Errorf("login after the own change: must change %v, %v", p.MustChangePassword, err)
	}
	if err := f.m.ResetPassword(f.ctx, PersonActor(first), dev.ID, strongPassword); err != nil {
		t.Fatal(err)
	}
	if p, err := f.m.Login(f.ctx, UserPort, "dev", strongPassword); err != nil || !p.MustChangePassword {
		t.Errorf("login after a reset: must change %v, %v", p.MustChangePassword, err)
	}
	if _, err := f.m.Login(f.ctx, UserPort, "dev", next); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the password before the reset: %v", err)
	}
}

func TestResetPasswordRefused(t *testing.T) {
	f := newFixture(t)
	admin := f.user(t, "admin", Admin)
	sec := f.user(t, "sec", SecurityAdmin)
	carol := createOIDC(t, f, "carol")
	if _, err := f.m.CreateBreakGlass(f.ctx, f.root); err != nil {
		t.Fatal(err)
	}
	glass, err := f.st.UserByName(f.ctx, breakGlassName)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		by   Actor
		id   int64
		pw   string
		want string
	}{
		{"security admin", PersonActor(sec), admin.ID, strongPassword, "needs users.write"},
		{"own password", PersonActor(admin), admin.ID, strongPassword, "your own password"},
		{"OIDC user", f.root, carol, strongPassword, "not a local account"},
		{"break-glass admin", f.root, glass.ID, strongPassword, "not a local account"},
		{"short password", f.root, sec.ID, "short", "at least 15"},
		{"unknown user", f.root, 99, strongPassword, "not found"},
	} {
		err := f.m.ResetPassword(f.ctx, c.by, c.id, c.pw)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
}
