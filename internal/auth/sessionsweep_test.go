// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestSweepSessions checks that one sweep ends the sessions past their idle timeout, their lifetime, or a lifetime
// lowered after the login, and the break-glass sessions past their shorter limits, with one entry by mirror itself
// that counts them, and keeps the others.
func TestSweepSessions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	f.user(t, "admin", Admin)
	secret, err := f.m.CreateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	_, idle := f.session(t, UserPort, "dev", strongPassword)
	_, glass := f.session(t, AdminPort, BreakGlassName, secret.Reveal())
	f.clock.advance(14 * time.Minute)
	_, live := f.session(t, UserPort, "dev", strongPassword)
	_, adminLive := f.session(t, AdminPort, "admin", strongPassword)
	f.clock.advance(16 * time.Minute)
	if _, err := f.check(UserPort, live); err != nil {
		t.Fatal(err)
	}
	f.rec.start(0)
	if n, err := f.m.SweepSessions(f.ctx); err != nil || n != 2 {
		t.Fatalf("SweepSessions = %d, %v", n, err)
	}
	wantEntry(t, f.rec.records, KindSessionEnd, "system", Note{"sessions_ended", "2"}, Note{"reason", "sweep"})
	for _, id := range []SessionID{idle, glass} {
		if _, err := f.check(UserPort, id); !errors.Is(err, ErrUnauthenticated) || errors.As(err,
			new(*SessionEndedError)) {
			t.Errorf("a swept session: %v", err)
		}
	}
	if _, err := f.check(AdminPort, adminLive); err != nil {
		t.Errorf("a live session after the sweep: %v", err)
	}
	f.rec.start(0)
	if n, err := f.m.SweepSessions(f.ctx); err != nil || n != 0 || len(f.rec.records) != 0 {
		t.Errorf("a sweep without sessions that are over: %d, %v, %d entries", n, err, len(f.rec.records))
	}
	sweepLowerAge(t, f, dev.ID)
}

// sweepLowerAge lowers auth.max_session_age and checks that a sweep whose entry fails ends nothing, and that the next
// one ends the two sessions of user id that the lower age makes over.
func sweepLowerAge(t *testing.T, f *fixture, id int64) {
	t.Helper()
	set := DefaultSettings()
	set.MaxSessionAge = 15 * time.Minute
	if err := f.m.Reload(f.ctx, set); err != nil {
		t.Fatal(err)
	}
	f.rec.start(1)
	if n, err := f.m.SweepSessions(f.ctx); !errors.Is(err, ErrUnavailable) || n != 0 {
		t.Errorf("a sweep whose entry fails: %d, %v", n, err)
	}
	if len(f.sessionsOf(t, id)) != 1 {
		t.Error("a sweep without its entry ended the session")
	}
	f.rec.start(0)
	if n, err := f.m.SweepSessions(f.ctx); err != nil || n != 2 {
		t.Errorf("a sweep after a lower auth.max_session_age: %d, %v", n, err)
	}
}

// TestSweepLoop checks that the loop sweeps at once and at each tick, reports an error, and ends with its context.
func TestSweepLoop(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.user(t, "dev", Developer)
	f.session(t, UserPort, "dev", strongPassword)
	f.clock.advance(time.Hour)
	ctx, cancel := context.WithCancel(f.ctx)
	tick := make(chan time.Time)
	errs := make(chan error, 2)
	done := make(chan struct{})
	f.rec.start(1)
	go func() {
		defer close(done)
		f.m.sweepLoop(ctx, tick, func(err error) { errs <- err })
	}()
	tick <- time.Time{}
	tick <- time.Time{}
	cancel()
	<-done
	close(errs)
	if err := <-errs; !errors.Is(err, ErrUnavailable) {
		t.Errorf("the failed first sweep was reported as %v", err)
	}
	if len(f.rec.records) != 1 {
		t.Errorf("%d entries after a failed sweep and a good one", len(f.rec.records))
	}
	f.rec.start(0)
	f.session(t, UserPort, "dev", strongPassword)
	f.clock.advance(time.Hour)
	reported := 0
	ctx, cancel = context.WithCancel(f.ctx)
	cancel()
	f.m.sweepLoop(ctx, nil, func(error) { reported++ })
	if reported != 0 {
		t.Error("a sweep that failed because its context ended was reported")
	}
}

// TestRunSweepsStops checks that RunSweeps returns when its context ends.
func TestRunSweepsStops(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	f.m.RunSweeps(ctx, func(err error) { t.Error(err) })
}

// TestLocalAccountsOff checks that turning auth.local_accounts off ends the sessions of local accounts with an
// entry by mirror itself, at the reload, at the next request, and at a sweep, and keeps the break-glass admin.
func TestLocalAccountsOff(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	secret, err := f.m.CreateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	f.session(t, UserPort, "dev", strongPassword)
	_, glass := f.session(t, AdminPort, BreakGlassName, secret.Reveal())
	off := DefaultSettings()
	off.LocalAccounts = false
	f.rec.start(0)
	if err := f.m.Reload(f.ctx, off); err != nil {
		t.Fatal(err)
	}
	wantEntry(t, f.rec.records, KindSessionEnd, "system", Note{"sessions_ended", "1"},
		Note{"reason", "local-accounts-off"})
	if len(f.sessionsOf(t, dev.ID)) != 0 {
		t.Error("a session of a local account stayed")
	}
	if _, err := f.check(AdminPort, glass); err != nil {
		t.Errorf("the break-glass session: %v", err)
	}
	bad := off
	bad.IdleTimeout = time.Hour
	if err := f.m.Reload(f.ctx, bad); err == nil || f.m.settings().IdleTimeout != off.IdleTimeout {
		t.Errorf("a reload with a bad setting: %v", err)
	}
	// A session that a request finds while the setting is off ends there.
	if err := f.m.Reload(f.ctx, DefaultSettings()); err != nil {
		t.Fatal(err)
	}
	_, id := f.session(t, UserPort, "dev", strongPassword)
	f.m.setMu.Lock()
	f.m.set = off
	f.m.setMu.Unlock()
	var ended *SessionEndedError
	if _, err := f.check(UserPort, id); !errors.As(err, &ended) || ended.Reason != EndLocalAccountsOff ||
		ended.Error() != "the session ended: local accounts are turned off; log in another way" {
		t.Errorf("a request of a local account while off: %v", err)
	}
	f.m.setMu.Lock()
	f.m.set = DefaultSettings()
	f.m.setMu.Unlock()
	f.session(t, UserPort, "dev", strongPassword)
	f.m.setMu.Lock()
	f.m.set = off
	f.m.setMu.Unlock()
	if n, err := f.m.SweepSessions(f.ctx); err != nil || n != 1 {
		t.Errorf("a sweep while off: %d, %v", n, err)
	}
	f.session(t, AdminPort, BreakGlassName, secret.Reveal())
	f.m.setMu.Lock()
	f.m.set = DefaultSettings()
	f.m.setMu.Unlock()
	f.session(t, UserPort, "dev", strongPassword)
	f.rec.start(1)
	if err := f.m.Reload(f.ctx, off); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a reload whose entry fails: %v", err)
	}
	f.rec.start(1)
	if _, err := f.m.SweepSessions(f.ctx); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a sweep whose entry of local sessions fails: %v", err)
	}
}

// TestSessionLimit checks that the 11th login of a user ends the oldest session, with an entry by the user.
func TestSessionLimit(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	_, first := f.session(t, UserPort, "dev", strongPassword)
	for range maxUserSessions - 1 {
		f.clock.advance(time.Second)
		f.session(t, UserPort, "dev", strongPassword)
	}
	f.clock.advance(time.Second)
	f.rec.start(0)
	f.session(t, UserPort, "dev", strongPassword)
	if n := len(f.sessionsOf(t, dev.ID)); n != maxUserSessions {
		t.Errorf("%d sessions", n)
	}
	sum, _ := parseSessionID(first.Reveal())
	wantEntry(t, f.rec.records, KindSessionEnd, userNote(dev).Value, Note{"session", sessionRef(sum)},
		Note{"reason", "limit"})
	if _, err := f.check(UserPort, first); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the oldest session: %v", err)
	}
}

// TestLoginReplaces checks that a login ends the session of the cookie it replaces, with an entry, and leaves a
// cookie of the other port, an unknown id, or a malformed one alone.
func TestLoginReplaces(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	f.user(t, "admin", Admin)
	from := Origin{Port: UserPort, Address: testAddr}
	_, old := f.session(t, UserPort, "dev", strongPassword)
	_, other := f.session(t, AdminPort, "admin", strongPassword)
	f.rec.start(0)
	if _, _, err := f.m.LoginWith(f.ctx, from, LoginRequest{Name: "dev", Password: strongPassword,
		Replaces: old.Reveal()}); err != nil {
		t.Fatal(err)
	}
	sum, _ := parseSessionID(old.Reveal())
	wantEntry(t, f.rec.records, KindSessionEnd, userNote(dev).Value, Note{"session", sessionRef(sum)},
		Note{"reason", "replaced"})
	if _, err := f.check(UserPort, old); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the replaced session: %v", err)
	}
	for _, raw := range []string{other.Reveal(), old.Reveal(), "x"} {
		if _, _, err := f.m.LoginWith(f.ctx, from, LoginRequest{Name: "dev", Password: strongPassword,
			Replaces: raw}); err != nil {
			t.Error(err)
		}
	}
	if _, err := f.check(AdminPort, other); err != nil {
		t.Errorf("a session of the other port: %v", err)
	}
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	_, _, err := f.m.LoginWith(f.ctx, from, LoginRequest{Name: "dev", Password: strongPassword,
		Replaces: other.Reveal()})
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("a login with a closed store: %v", err)
	}
}

func TestSettingsCheck(t *testing.T) {
	t.Parallel()
	bad := DefaultSettings()
	bad.IdleTimeout = time.Hour
	if bad.Check() == nil || DefaultSettings().Check() != nil {
		t.Error("Check does not run the checks of Reload")
	}
}
