// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/iotest"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// TestActorIsSystem checks that only mirror itself is the system actor: an operator on the host or a person who
// could pass for it would write audit log entries in the name of mirror.
func TestActorIsSystem(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		a    Actor
		want bool
	}{
		{"mirror itself", SystemActor(Origin{}), true},
		{"operator on the host", LocalActor("root"), false},
		{"person", PersonActor(Person{ID: 1, Name: "dev", Role: Admin}), false},
		{"nobody", Actor{}, false},
	}
	for _, tc := range cases {
		if got := tc.a.IsSystem(); got != tc.want {
			t.Errorf("%s: IsSystem = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestSucceedOnNameKeyFreesBucket checks that the end of a try on a name that is no account frees its bucket for
// the next try and keeps the count of the tries refused while it ran, so their entry is still written.
func TestSucceedOnNameKeyFreesBucket(t *testing.T) {
	t.Parallel()
	w := newTestWaits(t)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	k := w.nameKey("nobody")
	if refused, _ := w.begin(k, now); refused != nil {
		t.Fatalf("first try refused: %v", refused.answer)
	}
	if refused, _ := w.begin(k, now); refused == nil {
		t.Fatal("a second try while the first runs was not refused")
	}
	w.succeed(k)
	refused, ended := w.begin(k, now)
	if refused != nil {
		t.Fatalf("a try after the end of the first is refused: %v", refused.answer)
	}
	if ended == nil || ended.refused != 1 {
		t.Errorf("ended = %+v, want the one refused try", ended)
	}
}

var errRandom = errors.New("the random source failed")

// TestLoginRandomFails checks that a login whose session id cannot be made fails without a session and without a
// login entry: an id from a broken source could be guessed.
func TestLoginRandomFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	f.rec.start(0)
	f.m.random = iotest.ErrReader(errRandom)
	_, _, err := f.m.Login(f.ctx, Origin{Port: UserPort, Address: testAddr}, "dev", strongPassword)
	if !errors.Is(err, errRandom) {
		t.Fatalf("Login with a broken random source: %v, want the cause", err)
	}
	if n := len(f.sessionsOf(t, dev.ID)); n != 0 {
		t.Errorf("%d sessions after a failed login", n)
	}
	for _, r := range f.rec.records {
		if r.Kind == KindLogin {
			t.Errorf("a login entry without a session: %+v", r)
		}
	}
}

// TestLoginReplacesDatabaseFails checks a login that replaces the session of the cookie while the database fails
// at each step in turn: no failing run is answered as a wrong password, and the run that succeeds finds the old
// session open and ends it, so a failed run left neither a new session nor an ended old one behind.
func TestLoginReplacesDatabaseFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	_, old := f.session(t, UserPort, "dev", strongPassword)
	from := Origin{Port: UserPort, Address: testAddr}
	sweep(t, "Login that replaces a session", func(ctx context.Context) error {
		_, _, err := f.m.LoginWith(ctx, from, LoginRequest{Name: "dev", Password: strongPassword,
			Replaces: old.Reveal()})
		if errors.Is(err, ErrUnauthenticated) || errors.Is(err, ErrForbidden) {
			t.Errorf("a failing database answered as a refusal: %v", err)
		}
		return err
	})
	oldSum, _ := parseSessionID(old.Reveal())
	all := f.sessionsOf(t, dev.ID)
	if len(all) != 1 || all[0].IDSHA256 == oldSum {
		t.Errorf("sessions after the sweep: %d, the old one kept: %v", len(all), len(all) > 0 && all[0].IDSHA256 == oldSum)
	}
}

// TestLoginEntryFails checks that a login whose audit log entry inside the transaction fails writes nothing: no new
// hash, no session, and no ended session (decision 0027).
func TestLoginEntryFails(t *testing.T) {
	t.Parallel()
	t.Run("rehash", func(t *testing.T) {
		f := newFixture(t)
		dev := f.user(t, "dev", Developer)
		before, err := f.st.User(f.ctx, dev.ID)
		if err != nil {
			t.Fatal(err)
		}
		f.m.params.Time = 2
		// The first entry of the transaction is the one of the new hash.
		f.rec.start(1)
		if _, err := f.login(UserPort, "dev", strongPassword); !errors.Is(err, errRecord) {
			t.Fatalf("login with a failing entry of the rehash: %v", err)
		}
		after, err := f.st.User(f.ctx, dev.ID)
		if err != nil || after.PasswordHash != before.PasswordHash {
			t.Errorf("the hash changed without its entry: %v", err)
		}
		if n := len(f.sessionsOf(t, dev.ID)); n != 0 {
			t.Errorf("%d sessions after a failed login", n)
		}
	})
	t.Run("session over the limit", func(t *testing.T) {
		f := newFixture(t)
		dev := f.user(t, "dev", Developer)
		for range maxUserSessions {
			f.clock.advance(time.Second)
			f.session(t, UserPort, "dev", strongPassword)
		}
		before := f.sessionsOf(t, dev.ID)
		// The login entry is the first; the end of the oldest session is the second.
		f.rec.start(2)
		if _, err := f.login(UserPort, "dev", strongPassword); !errors.Is(err, errRecord) {
			t.Fatalf("login with a failing entry of the session limit: %v", err)
		}
		after := f.sessionsOf(t, dev.ID)
		if !slices.EqualFunc(before, after, func(a, b store.Session) bool { return a.IDSHA256 == b.IDSHA256 }) {
			t.Errorf("sessions changed: %d before, %d after", len(before), len(after))
		}
	})
}

// TestNoAdminRoleEntryFails checks that a reader on the admin port is refused also when the entry of the refusal
// cannot be written, and that the answer says the audit log is unavailable.
func TestNoAdminRoleEntryFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.user(t, "reader", Reader)
	f.rec.start(1)
	_, err := f.login(AdminPort, "reader", strongPassword)
	for _, want := range []error{ErrNoAdminRole, ErrUnavailable, errRecord} {
		if !errors.Is(err, want) {
			t.Errorf("login of a reader on the admin port: %v, want %v", err, want)
		}
	}
}

// TestSessionAdminDatabaseFails checks the list and the end of sessions and the list of tokens while the database
// fails at each step in turn: a failing read is ErrUnavailable, never an empty list or a refusal, and the end of a
// session happens once.
func TestSessionAdminDatabaseFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken})
	f.session(t, UserPort, "dev", strongPassword)
	_, logout := f.session(t, UserPort, "dev", strongPassword)
	reads := []struct {
		name string
		op   func(context.Context) error
	}{
		{"ListTokens", func(ctx context.Context) error { _, err := f.m.ListTokens(ctx, f.root); return err }},
		{"Sessions", func(ctx context.Context) error { _, err := f.m.Sessions(ctx, f.root, 0); return err }},
	}
	for _, r := range reads {
		sweep(t, r.name, func(ctx context.Context) error {
			err := r.op(ctx)
			if err != nil && !errors.Is(err, ErrUnavailable) {
				t.Errorf("%s with a failing database: %v, want ErrUnavailable", r.name, err)
			}
			return err
		})
	}
	logoutSum, _ := parseSessionID(logout.Reveal())
	var ref string
	for _, s := range f.sessionsOf(t, dev.ID) {
		if s.IDSHA256 != logoutSum {
			ref = sessionRef(s.IDSHA256)
		}
	}
	sweep(t, "EndSession", func(ctx context.Context) error {
		err := f.m.EndSession(ctx, f.root, ref)
		if errors.Is(err, store.ErrNotFound) {
			t.Errorf("EndSession found the session ended by a failed run: %v", err)
		}
		return err
	})
	sweep(t, "Logout", func(ctx context.Context) error {
		err := f.m.Logout(ctx, Origin{Port: UserPort, Address: testAddr}, logout.Reveal())
		if errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Logout found the session ended by a failed run: %v", err)
		}
		return err
	})
	if n := len(f.sessionsOf(t, dev.ID)); n != 0 {
		t.Errorf("%d sessions after the sweeps", n)
	}
}

// TestLocalAccountsOffWithoutSessions checks that turning local accounts off with no open session of a local
// account writes no session.end entry: an entry that ended nothing would mislead an investigation.
func TestLocalAccountsOffWithoutSessions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.user(t, "dev", Developer)
	f.rec.start(0)
	off := DefaultSettings()
	off.LocalAccounts = false
	if err := f.m.Reload(f.ctx, off); err != nil {
		t.Fatal(err)
	}
	if len(f.rec.records) != 0 {
		t.Errorf("entries without an ended session: %+v", f.rec.records)
	}
	if n, err := f.m.SweepSessions(f.ctx); err != nil || n != 0 || len(f.rec.records) != 0 {
		t.Errorf("SweepSessions = %d, %v, entries %+v", n, err, f.rec.records)
	}
}

// TestChangePasswordDuringWait checks that a change of the password during the wait after wrong current passwords
// is refused without a check, also with the right current password, and changes nothing.
func TestChangePasswordDuringWait(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	p := f.user(t, "dev", Developer)
	dev := PersonActor(p)
	before, err := f.st.User(f.ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	next := "another long passphrase here"
	for range freeTries {
		if err := f.m.ChangePassword(f.ctx, dev, wrongPassword, next); err == nil {
			t.Fatal("a wrong current password was accepted")
		}
	}
	wantWait(t, "right current password during the wait", f.m.ChangePassword(f.ctx, dev, strongPassword, next), 5,
		30*time.Second)
	after, err := f.st.User(f.ctx, p.ID)
	if err != nil || after.PasswordHash != before.PasswordHash {
		t.Errorf("the password changed during the wait: %v", err)
	}
}
