// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"crypto/rand"
	"errors"
	"strconv"
	"testing"
	"testing/iotest"
	"time"
)

const wrongPassword = "wrong password, long enough"

func TestWaitAfter(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// newTestWaits returns empty waits with a secret from crypto/rand.
func newTestWaits(t *testing.T) *loginWaits {
	t.Helper()
	w, err := newLoginWaits(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// TestConcurrentTry checks that a try that starts while another try of the same name runs is refused without a
// check, so tries sent at the same moment do not get around the wait.
func TestConcurrentTry(t *testing.T) {
	t.Parallel()
	w := newTestWaits(t)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	k := w.nameKey("dev")
	if refused, _ := w.begin(k, now); refused != nil {
		t.Fatal(refused.answer)
	}
	if refused, _ := w.begin(w.nameKey("DEV"), now); refused == nil || !refused.first ||
		refused.answer.Wait != time.Second {
		t.Errorf("a second try at once: %+v", refused)
	}
	w.abort(k)
	if refused, ended := w.begin(k, now); refused != nil || ended == nil || ended.refused != 1 {
		t.Errorf("a try after an aborted one: %+v, %+v", refused, ended)
	}
	if n, d := w.fail(accountKey(7), now); n != 1 || d != 0 {
		t.Errorf("fail of a new account = %d, %s", n, d)
	}
	if _, err := newLoginWaits(iotest.ErrReader(errors.New("no randomness"))); err == nil {
		t.Error("waits without a secret")
	}
}

// TestUnknownBuckets checks the fixed table of names that are no account: a name keeps its bucket without regard to
// ASCII case, two processes put a name in different buckets, names of one bucket share a streak, and a spray of
// names drops nothing.
func TestUnknownBuckets(t *testing.T) {
	t.Parallel()
	w, other := newTestWaits(t), newTestWaits(t)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	if len(w.unknown) != 1<<16 {
		t.Errorf("%d buckets, want 65536", len(w.unknown))
	}
	if w.nameKey("Dev") != w.nameKey("dEV") || w.nameKey("dev").user != 0 {
		t.Error("a name has two keys")
	}
	a, b, same := bucketPair(t, w, other)
	if same > unknownBuckets/8 {
		t.Errorf("%d of %d names share their bucket in two processes", same, 2*unknownBuckets)
	}
	w.begin(accountKey(1), now)
	w.fail(accountKey(1), now)
	for range freeTries {
		w.begin(w.nameKey(a), now)
		w.fail(w.nameKey(a), now)
	}
	if refused, _ := w.begin(w.nameKey(b), now); refused == nil || refused.answer.Failures != freeTries {
		t.Errorf("a name of the same bucket does not wait: %+v", refused)
	}
	w.reset(w.nameKey(b))
	if s := w.accounts[1]; s == nil || s.fails != 1 || len(w.accounts) != 1 {
		t.Error("the streak of an account was dropped")
	}
	if w.unknown[w.nameKey(a).bucket].fails != freeTries {
		t.Error("a reset cleared the streak of a bucket")
	}
}

// bucketPair returns two names of one bucket of w, and how many of the names it tried have the same bucket in other.
func bucketPair(t *testing.T, w, other *loginWaits) (string, string, int) {
	t.Helper()
	same, seen := 0, map[int]string{}
	var a, b string
	for i := range 2 * unknownBuckets {
		name := "n" + strconv.Itoa(i)
		k := w.nameKey(name)
		if k.bucket < 0 || k.bucket >= unknownBuckets {
			t.Fatalf("bucket %d", k.bucket)
		}
		if k == other.nameKey(name) {
			same++
		}
		if prev, ok := seen[k.bucket]; ok && a == "" {
			a, b = prev, name
		}
		seen[k.bucket] = name
	}
	return a, b, same
}

// TestRefusedTriesEntries checks the entries of the tries refused during a wait: the first writes login.fail, the
// others nothing, and the end of the wait one entry by mirror itself with their count, at the next try or at the
// sweep.
func TestRefusedTriesEntries(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	for range freeTries {
		_, _ = f.login(UserPort, "dev", wrongPassword)
	}
	f.rec.start(0)
	for range 3 {
		if _, err := f.login(UserPort, "dev", strongPassword); !errors.As(err, new(*WaitError)) {
			t.Fatal(err)
		}
	}
	if len(f.rec.records) != 1 {
		t.Fatalf("%d entries for 3 refused tries", len(f.rec.records))
	}
	wantEntry(t, f.rec.records, KindLoginFail, "address:192.0.2.1", userNote(dev), Note{"result", "wait"})
	f.clock.advance(30 * time.Second)
	f.rec.start(0)
	_, _ = f.login(UserPort, "dev", wrongPassword)
	if len(f.rec.records) != 2 || f.rec.records[0].Actor.Name() != "system" {
		t.Fatalf("entries after the wait: %+v", f.rec.records)
	}
	wantEntry(t, f.rec.records, KindLoginFail, "system", userNote(dev), Note{"result", "refused-during-wait"},
		Note{"refused", "3"})
	for range 2 {
		_, _ = f.login(UserPort, "dev", strongPassword)
	}
	f.clock.advance(time.Minute)
	f.rec.start(0)
	if _, err := f.m.SweepSessions(f.ctx); err != nil {
		t.Fatal(err)
	}
	wantEntry(t, f.rec.records, KindLoginFail, "system", userNote(dev), Note{"refused", "2"})
	_, _ = f.login(UserPort, "dev", wrongPassword)
	_, _ = f.login(UserPort, "dev", strongPassword)
	f.rec.start(1)
	f.clock.advance(2 * time.Minute)
	if _, err := f.login(UserPort, "dev", strongPassword); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a try whose entry of the ended wait failed: %v", err)
	}
}

// TestChangePasswordWaits checks that a wrong current password counts as a failed login of the account.
func TestChangePasswordWaits(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// TestSucceedKeepsRefused checks that a try refused while another try ran is counted after that try succeeds, so its
// entry is written as after a wait.
func TestSucceedKeepsRefused(t *testing.T) {
	t.Parallel()
	w := newTestWaits(t)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	k := accountKey(3)
	w.begin(k, now)
	if refused, _ := w.begin(k, now); refused == nil {
		t.Fatal("a second try at once was not refused")
	}
	w.succeed(k)
	if got := w.ended(now); len(got) != 1 || got[0].refused != 1 {
		t.Errorf("ended = %+v", got)
	}
	if s := w.accounts[3]; s == nil || s.fails != 0 || s.busy {
		t.Errorf("streak after a success: %+v", s)
	}
	w.begin(k, now)
	w.succeed(k)
	if _, ok := w.accounts[3]; ok {
		t.Error("a success without refused tries kept the streak")
	}
}

// TestWaitEndPutBack checks that the count of a wait whose entry could not be written is kept for the next sweep.
func TestWaitEndPutBack(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	for range freeTries {
		_, _ = f.login(UserPort, "dev", wrongPassword)
	}
	for range 3 {
		_, _ = f.login(UserPort, "dev", strongPassword)
	}
	f.clock.advance(time.Minute)
	f.rec.start(1)
	if _, err := f.m.SweepSessions(f.ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a sweep whose entry fails: %v", err)
	}
	f.rec.start(0)
	if _, err := f.m.SweepSessions(f.ctx); err != nil {
		t.Fatal(err)
	}
	wantEntry(t, f.rec.records, KindLoginFail, "system", userNote(dev), Note{"refused", "3"})
	_, _ = f.login(UserPort, "dev", wrongPassword)
	for range 2 {
		_, _ = f.login(UserPort, "dev", strongPassword)
	}
	f.clock.advance(time.Hour)
	f.rec.start(1)
	if _, err := f.login(UserPort, "dev", strongPassword); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a try whose entry of the ended wait fails: %v", err)
	}
	f.rec.start(0)
	if _, err := f.login(UserPort, "dev", strongPassword); err != nil {
		t.Fatal(err)
	}
	wantEntry(t, f.rec.records, KindLoginFail, "system", userNote(dev), Note{"refused", "2"})
}
