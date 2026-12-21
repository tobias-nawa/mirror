// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestBreakGlassNameOffAdminPort checks that the break-glass name on the user port is a name that is no account: a
// flood of tries there neither makes the break-glass admin wait nor disables its secret, and the entries do not name
// the account.
func TestBreakGlassNameOffAdminPort(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	secret, err := f.m.CreateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	f.rec.start(0)
	for range disableAtFails {
		if _, err := f.login(UserPort, BreakGlassName, secret.Reveal()); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("break-glass on the user port: %v", err)
		}
		f.clock.advance(time.Hour)
	}
	for _, r := range f.rec.records {
		for _, n := range r.Notes {
			if n.Name == "user" || n.Value == "break-glass" {
				t.Fatalf("entry %s names the break-glass admin: %+v", r.Kind, r.Notes)
			}
		}
	}
	if _, err := f.login(AdminPort, BreakGlassName, secret.Reveal()); err != nil {
		t.Errorf("break-glass on the admin port after 100 tries on the user port: %v", err)
	}
}

// TestLoginRace checks that a login whose account changed between the check of the password and the write of the
// session starts no session and writes login.fail: a new password, a disabled user, and a new role.
func TestLoginRace(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(f *fixture, id int64) error{
		"new password": func(f *fixture, id int64) error {
			return f.m.ResetPassword(f.ctx, f.root, id, "a password the admin set here")
		},
		"disabled": func(f *fixture, id int64) error { return f.m.SetDisabled(f.ctx, f.root, id, true) },
		"new role": func(f *fixture, id int64) error { return f.m.SetRole(f.ctx, f.root, id, Reader) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			dev := f.user(t, "dev", Developer)
			f.m.checked = func() {
				f.m.checked = nil
				if err := change(f, dev.ID); err != nil {
					t.Fatal(err)
				}
			}
			f.rec.start(0)
			if _, err := f.login(UserPort, "dev", strongPassword); !errors.Is(err, errChanged) {
				t.Fatalf("a login that raced with a change: %v", err)
			}
			if n := len(f.sessionsOf(t, dev.ID)); n != 0 {
				t.Errorf("%d sessions", n)
			}
			wantEntry(t, f.rec.records, KindLoginFail, "address:192.0.2.1", userNote(dev), Note{"result", "changed"})
		})
	}
}

// TestChangePasswordRace checks that a change of one's own password that raced with a password an admin set keeps
// the admin's password.
func TestChangePasswordRace(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	p := f.user(t, "dev", Developer)
	set := "a password the admin set here"
	f.m.checked = func() {
		f.m.checked = nil
		if err := f.m.ResetPassword(f.ctx, f.root, p.ID, set); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.m.ChangePassword(f.ctx, PersonActor(p), strongPassword, "another long passphrase here"); !errors.Is(err,
		errChanged) {
		t.Fatalf("a change that raced with a reset: %v", err)
	}
	if _, err := f.login(UserPort, "dev", set); err != nil {
		t.Errorf("the password the admin set: %v", err)
	}
}

// TestChangePasswordFailures checks that a wrong current password is a failed login: it writes login.fail by the
// person, and the 100th in a row disables the password.
func TestChangePasswordFailures(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	p := f.user(t, "dev", Developer)
	by := PersonActor(p).From(Origin{Port: UserPort, Address: testAddr})
	next := "another long passphrase here"
	f.rec.start(0)
	if err := f.m.ChangePassword(f.ctx, by, wrongPassword, next); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal(err)
	}
	wantEntry(t, f.rec.records, KindLoginFail, userNote(p).Value, userNote(p),
		Note{"result", "wrong-current-password"}, Note{"failures", "1"})
	for range disableAtFails - 2 {
		f.clock.advance(time.Hour)
		_ = f.m.ChangePassword(f.ctx, by, wrongPassword, next)
	}
	f.clock.advance(time.Hour)
	f.rec.start(0)
	wantWait(t, "100th wrong current password", f.m.ChangePassword(f.ctx, by, wrongPassword, next), 100, time.Hour)
	wantEntry(t, f.rec.records, KindUserSignInChange, userNote(p).Value, Note{"password", "disabled"})
	if u, err := f.st.User(f.ctx, p.ID); err != nil || !u.PasswordDisabled {
		t.Errorf("after 100 wrong current passwords: %+v, %v", u, err)
	}
}

// TestFailureEntriesOutliveHangUp checks that the entry of a failed login and the disable at the 100th failure are
// written when the client has hung up and its context has ended.
func TestFailureEntriesOutliveHangUp(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	u, err := f.st.User(f.ctx, dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	gone, cancel := context.WithCancel(f.ctx)
	cancel()
	try := loginTry{from: Origin{Port: UserPort, Address: testAddr}, user: u, known: true, key: accountKey(u.ID),
		by: clientActor(Origin{Port: UserPort, Address: testAddr}), wrong: "wrong"}
	f.rec.start(0)
	if err := f.m.failed(gone, try); errors.Is(err, ErrUnavailable) || len(f.rec.records) != 1 {
		t.Fatalf("a failure after a hang-up: %v, %d entries", err, len(f.rec.records))
	}
	for range disableAtFails - 2 {
		f.m.waits.fail(try.key, f.clock.now())
	}
	if err := f.m.failed(gone, try); errors.Is(err, ErrUnavailable) {
		t.Fatalf("the 100th failure after a hang-up: %v", err)
	}
	if u, err := f.st.User(f.ctx, dev.ID); err != nil || !u.PasswordDisabled {
		t.Errorf("the 100th failure after a hang-up did not disable: %+v, %v", u, err)
	}
	f.rec.start(0)
	if err := f.m.recordFail(gone, try, "wait"); err != nil || len(f.rec.records) != 1 {
		t.Errorf("a refusal after a hang-up: %v", err)
	}
	if err := f.m.recordWaitEnded(gone, waitsEnded{key: try.key, refused: 2}); err != nil {
		t.Errorf("the end of a wait after a hang-up: %v", err)
	}
}

// TestSessionLimitKeepsNew checks that the cap of sessions never ends the session that the login creates, also when
// the clock stepped back and the others look newer.
func TestSessionLimitKeepsNew(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	f.clock.advance(time.Hour)
	for range maxUserSessions {
		f.clock.advance(time.Second)
		f.session(t, UserPort, "dev", strongPassword)
	}
	f.clock.advance(-2 * time.Hour)
	_, fresh := f.session(t, UserPort, "dev", strongPassword)
	if _, err := f.check(UserPort, fresh); err != nil {
		t.Errorf("the new session: %v", err)
	}
	if n := len(f.sessionsOf(t, dev.ID)); n != maxUserSessions {
		t.Errorf("%d sessions", n)
	}
}
