// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

const wrongPassword = "wrong password, long enough"

func TestWaitAfter(t *testing.T) {
	for fails, want := range map[int]time.Duration{0: 0, 4: 0, 5: 30 * time.Second, 6: time.Minute,
		7: 2 * time.Minute, 11: 32 * time.Minute, 12: time.Hour, 13: time.Hour, 100: time.Hour} {
		if got := waitAfter(fails); got != want {
			t.Errorf("waitAfter(%d) = %s, want %s", fails, got, want)
		}
	}
}

// TestLoginWaits checks the waits after failed logins: four failures get the plain answer, the 5th waits 30 seconds,
// the wait doubles with each failure, a try during the wait is refused without a check even with the right password,
// and a login with the right password ends the series. A name that is no account gets the same answers, without
// regard to ASCII case.
func TestLoginWaits(t *testing.T) {
	f := newFixture(t)
	f.user(t, "dev", Developer)
	for _, name := range []string{"dev", "nobody"} {
		for i := 1; i <= 4; i++ {
			_, err := f.login(UserPort, name, wrongPassword)
			var wait *WaitError
			if !errors.Is(err, ErrUnauthenticated) || errors.As(err, &wait) {
				t.Fatalf("%s failure %d: %v", name, i, err)
			}
		}
		wantWait(t, name+" 5th failure", f.loginAs(UserPort, "DEV", name, wrongPassword), 5, 30*time.Second)
		f.clock.advance(29 * time.Second)
		wantWait(t, name+" during the wait", f.loginAs(UserPort, "dev", name, strongPassword), 5, time.Second)
		f.clock.advance(time.Second)
		wantWait(t, name+" 6th failure", f.loginAs(UserPort, "dev", name, wrongPassword), 6, time.Minute)
		f.clock.advance(time.Minute)
	}
	if _, err := f.login(UserPort, "dev", strongPassword); err != nil {
		t.Fatalf("the right password after the wait: %v", err)
	}
	if _, err := f.login(UserPort, "dev", wrongPassword); errors.As(err, new(*WaitError)) {
		t.Errorf("the series did not end with the right password: %v", err)
	}
}

// loginAs logs in as name, or as other when name is dev and other is not: both runs of a test see the same steps.
func (f *fixture) loginAs(port Port, name, other, pw string) error {
	if other != "dev" {
		name = other
	}
	_, err := f.login(port, name, pw)
	return err
}

func wantWait(t *testing.T, what string, err error, fails int, wait time.Duration) {
	t.Helper()
	var w *WaitError
	if !errors.As(err, &w) || !errors.Is(err, ErrUnauthenticated) || w.Failures != fails || w.Wait != wait {
		t.Fatalf("%s: %v, want %d failures and a wait of %s", what, err, fails, wait)
	}
	if w.Error() != "login failed: "+strconv.Itoa(fails)+" failures; next try in "+
		strconv.FormatInt(int64(wait/time.Second), 10)+" s" {
		t.Errorf("message %q", w.Error())
	}
}

// TestHundredFailuresDisable checks that the 100th failure in a row disables the password of an account with an
// entry by the client, that the right password then fails too, and that a password an admin sets works at once,
// without the wait of the old series. A name that is no account is never disabled and gets the same answers.
func TestHundredFailuresDisable(t *testing.T) {
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	admin := PersonActor(f.user(t, "admin", Admin)).From(Origin{Port: AdminPort, Address: testAddr})
	for i := 1; i < disableAtFails; i++ {
		_, _ = f.login(UserPort, "dev", wrongPassword)
		_, _ = f.login(UserPort, "nobody", wrongPassword)
		f.clock.advance(time.Hour)
	}
	f.rec.start(0)
	wantWait(t, "100th failure", f.loginAs(UserPort, "dev", "dev", wrongPassword), 100, time.Hour)
	wantEntry(t, f.rec.records, KindUserSignInChange, "address:192.0.2.1", userNote(dev), Note{"password", "disabled"},
		Note{"failures", "100"})
	wantEntry(t, f.rec.records, KindLoginFail, "address:192.0.2.1", userNote(dev), Note{"failures", "100"})
	wantWait(t, "100th failure of a name", f.loginAs(UserPort, "dev", "nobody", wrongPassword), 100, time.Hour)
	if u, err := f.st.User(f.ctx, dev.ID); err != nil || !u.PasswordDisabled {
		t.Fatalf("after 100 failures: %+v, %v", u, err)
	}
	f.clock.advance(time.Hour)
	wantWait(t, "right password while disabled", f.loginAs(UserPort, "dev", "dev", strongPassword), 101, time.Hour)
	if err := f.m.ResetPassword(f.ctx, admin, dev.ID, strongPassword); err != nil {
		t.Fatal(err)
	}
	if p, err := f.login(UserPort, "dev", strongPassword); err != nil || !p.MustChangePassword {
		t.Errorf("login with the password the admin set: %+v, %v", p, err)
	}
}

// TestBreakGlassWaits checks that the break-glass admin gets the same waits, and the same limit of 100.
func TestBreakGlassWaits(t *testing.T) {
	f := newFixture(t)
	secret, err := f.m.CreateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	for range disableAtFails {
		_, _ = f.login(AdminPort, BreakGlassName, wrongPassword)
		f.clock.advance(time.Hour)
	}
	if _, err := f.login(AdminPort, BreakGlassName, secret.Reveal()); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("break-glass after 100 failures: %v", err)
	}
	next, err := f.m.RotateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.login(AdminPort, BreakGlassName, next.Reveal()); err != nil {
		t.Errorf("break-glass with a new secret: %v", err)
	}
}

// TestConcurrentTry checks that a try that starts while another try of the same name runs is refused without a
// check, so tries sent at the same moment do not get around the wait.
func TestConcurrentTry(t *testing.T) {
	w := newLoginWaits()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	k := nameKey("dev")
	if err := w.begin(k, now); err != nil {
		t.Fatal(err)
	}
	if err := w.begin(nameKey("DEV"), now); !errors.As(err, new(*WaitError)) {
		t.Errorf("a second try at once: %v", err)
	}
	w.abort(k)
	if err := w.begin(k, now); err != nil {
		t.Errorf("a try after an aborted one: %v", err)
	}
	w.abort(accountKey(7))
	if n, d := w.fail(accountKey(7), now); n != 0 || d != 0 {
		t.Errorf("fail without a try = %d, %s", n, d)
	}
}

// TestUnknownNamesBounded checks that the table keeps at most maxUnknownNames names that are no account, drops the
// one seen longest ago, keeps a name whose try runs, and never drops an account.
func TestUnknownNamesBounded(t *testing.T) {
	w := newLoginWaits()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	if err := w.begin(accountKey(1), now); err != nil {
		t.Fatal(err)
	}
	w.fail(accountKey(1), now)
	for i := range maxUnknownNames {
		k := nameKey(strconv.Itoa(i))
		if err := w.begin(k, now.Add(time.Duration(i)*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			w.fail(k, now)
		}
	}
	if err := w.begin(nameKey("new"), now.Add(time.Hour)); err != nil {
		t.Fatalf("a new name in a full table: %v", err)
	}
	if _, ok := w.streaks[nameKey("1")]; ok || w.unknown != maxUnknownNames {
		t.Errorf("the oldest name stayed, %d names", w.unknown)
	}
	if _, ok := w.streaks[nameKey("0")]; !ok {
		t.Error("the name with a running try was dropped")
	}
	if s := w.streaks[accountKey(1)]; s == nil || s.fails != 1 {
		t.Error("the streak of an account was dropped")
	}
	full := newLoginWaits()
	full.unknown = maxUnknownNames
	if err := full.begin(nameKey("x"), now); !errors.As(err, new(*WaitError)) {
		t.Errorf("a table full of running tries: %v", err)
	}
	w.reset(nameKey("new"))
	if w.unknown != maxUnknownNames-1 {
		t.Errorf("%d names after a reset", w.unknown)
	}
}

// TestChangePasswordWaits checks that a wrong current password counts as a failed login of the account.
func TestChangePasswordWaits(t *testing.T) {
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	next := "another long passphrase here"
	for range freeTries - 1 {
		if err := f.m.ChangePassword(f.ctx, dev, wrongPassword, next); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal(err)
		}
	}
	wantWait(t, "5th wrong current password", f.m.ChangePassword(f.ctx, dev, wrongPassword, next), 5, 30*time.Second)
	wantWait(t, "login during the wait", f.loginAs(UserPort, "dev", "dev", strongPassword), 5, 30*time.Second)
	f.clock.advance(30 * time.Second)
	if err := f.m.ChangePassword(f.ctx, dev, strongPassword, next); err != nil {
		t.Errorf("the right current password after the wait: %v", err)
	}
}

// TestLoginEntries checks the audit log entries of logins: a failure names the client address as the actor and the
// account only when it exists, a success names the user and the session by its reference, and none holds the
// session id.
func TestLoginEntries(t *testing.T) {
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	f.user(t, "reader", Reader)
	f.rec.start(0)
	_, _ = f.login(UserPort, "nobody", strongPassword)
	_, _ = f.login(UserPort, "dev", wrongPassword)
	_, _ = f.login(AdminPort, "reader", strongPassword)
	_, id := f.session(t, UserPort, "dev", strongPassword)
	addr := "address:" + testAddr.String()
	wantEntry(t, f.rec.records, KindLoginFail, addr, Note{"account", "unknown"}, Note{"result", "wrong"})
	wantEntry(t, f.rec.records, KindLoginFail, addr, userNote(dev), Note{"method", "local"}, Note{"failures", "1"})
	wantEntry(t, f.rec.records, KindLoginFail, addr, Note{"result", "no-admin-role"})
	sum, _ := parseSessionID(id.Reveal())
	wantEntry(t, f.rec.records, KindLogin, userNote(dev).Value, Note{"session", sessionRef(sum)},
		Note{"session_port", "user"}, Note{"method", "local"}, Note{"expires", "2026-12-01T21:00:00Z"})
	for _, r := range f.rec.records {
		for _, n := range r.Notes {
			if n.Value == id.Reveal() || n.Name == "name" {
				t.Errorf("entry %s holds %s", r.Kind, n.Name)
			}
		}
	}
	// A failed login whose entry cannot be written is refused as unavailable.
	f.rec.start(1)
	if _, err := f.login(UserPort, "nobody", wrongPassword); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a failed login without its entry: %v", err)
	}
}

// TestLoginRefusals checks the logins that are refused before a password is checked.
func TestLoginRefusals(t *testing.T) {
	f := newFixture(t)
	f.user(t, "dev", Developer)
	if _, _, err := f.m.Login(f.ctx, Origin{Port: UserPort}, "dev", strongPassword); err == nil {
		t.Error("a login without a client address")
	}
	for _, p := range []Port{RepositoryPort, MetricsPort, ""} {
		if _, _, err := f.m.Login(f.ctx, Origin{Port: p, Address: testAddr}, "dev", strongPassword); !errors.Is(err,
			ErrForbidden) {
			t.Errorf("login on the %q port: %v", p, err)
		}
	}
}
