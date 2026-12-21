// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// session logs name in on port and returns the person and the session id.
func (f *fixture) session(t *testing.T, port Port, name, pw string) (Person, SessionID) {
	t.Helper()
	p, id, err := f.m.Login(f.ctx, Origin{Port: port, Address: testAddr}, name, pw)
	if err != nil {
		t.Fatalf("login %s on the %s port: %v", name, port, err)
	}
	return p, id
}

// check checks id on port.
func (f *fixture) check(port Port, id SessionID) (Actor, error) {
	return f.m.CheckSession(f.ctx, Origin{Port: port, Address: testAddr}, id.Reveal())
}

// sessionsOf returns the stored sessions of user id.
func (f *fixture) sessionsOf(t *testing.T, id int64) []store.Session {
	t.Helper()
	all, err := f.st.Sessions(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Session
	for _, s := range all {
		if s.UserID == id {
			out = append(out, s)
		}
	}
	return out
}

func TestSessionIDForm(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.user(t, "dev", Developer)
	_, a := f.session(t, UserPort, "dev", strongPassword)
	_, b := f.session(t, UserPort, "dev", strongPassword)
	if a.Reveal() == b.Reveal() {
		t.Fatal("two logins got one session id")
	}
	for _, id := range []SessionID{a, b} {
		sum, ok := parseSessionID(id.Reveal())
		if !ok || len(id.Reveal()) != sessionIDLen {
			t.Fatalf("session id of length %d does not parse", len(id.Reveal()))
		}
		if _, err := f.st.Session(f.ctx, sum); err != nil {
			t.Errorf("the session of a login is not stored by the hash of its id: %v", err)
		}
	}
	j, _ := json.Marshal(struct{ ID SessionID }{a})
	text, _ := a.MarshalText()
	for _, out := range []string{fmt.Sprint(a), fmt.Sprintf("%#v %v %q %x %+v", a, a, a, a, a), a.String(),
		a.GoString(), string(j), string(text), a.LogValue().String()} {
		if strings.Contains(out, a.Reveal()) {
			t.Errorf("printed the session id: %s", out)
		}
	}
}

func TestParseSessionID(t *testing.T) {
	t.Parallel()
	good := strings.Repeat("A", 42) + "E"
	if _, ok := parseSessionID(good); !ok {
		t.Fatal("a well-formed id is refused")
	}
	for _, v := range []string{"", good[:42], good + "A", strings.Repeat("A", 42) + "B", strings.Repeat("+", 43),
		strings.Repeat("/", 43), strings.Repeat("A", 41) + "==", strings.Repeat("A", 42) + "\n",
		strings.Repeat("\u00e4", 21) + "A"} {
		if _, ok := parseSessionID(v); ok {
			t.Errorf("parseSessionID(%q) accepted", v)
		}
	}
}

// FuzzParseSessionID checks that the parser of the cookie value never panics and accepts only the one spelling of
// an id: 32 bytes in base64url without padding.
func FuzzParseSessionID(f *testing.F) {
	for _, s := range []string{strings.Repeat("A", 42) + "E", strings.Repeat("_", 42) + "w", "", "abc",
		strings.Repeat("A", 43), strings.Repeat("A", 44)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		sum, ok := parseSessionID(v)
		if !ok {
			if sum != [32]byte{} {
				t.Fatal("a refused id has a hash")
			}
			return
		}
		raw, err := sessionEncoding.DecodeString(v)
		if err != nil || len(raw) != sessionIDBytes || sessionEncoding.EncodeToString(raw) != v {
			t.Fatalf("accepted %q, which is not the one spelling of 32 bytes", v)
		}
	})
}

// TestSessionBoundToPort checks that a session works on the port of its login only, also for an admin.
func TestSessionBoundToPort(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.user(t, "admin", Admin)
	p, user := f.session(t, UserPort, "admin", strongPassword)
	_, admin := f.session(t, AdminPort, "admin", strongPassword)
	for _, c := range []struct {
		port Port
		id   SessionID
		ok   bool
	}{{UserPort, user, true}, {AdminPort, admin, true}, {AdminPort, user, false}, {UserPort, admin, false},
		{RepositoryPort, user, false}, {MetricsPort, admin, false}} {
		a, err := f.check(c.port, c.id)
		if c.ok != (err == nil) {
			t.Errorf("session on the %s port: %v", c.port, err)
		}
		if err != nil && !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("session on the %s port: %v, want ErrUnauthenticated", c.port, err)
		}
		if got, _ := a.Person(); c.ok && (got.ID != p.ID || a.Origin().Port != c.port) {
			t.Errorf("session on the %s port names %+v from %+v", c.port, got, a.Origin())
		}
	}
	for _, raw := range []string{"", "x", strings.Repeat("A", 42) + "E"} {
		if _, err := f.m.CheckSession(f.ctx, Origin{Port: UserPort}, raw); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("session %q: %v", raw, err)
		}
	}
	s := f.sessionsOf(t, p.ID)
	if len(s) != 2 || !s[0].ExpiresAt.Equal(f.clock.t.Add(12*time.Hour)) {
		t.Errorf("stored sessions %+v", s)
	}
}

// TestSessionIdle checks auth.idle_timeout: each request moves the last use, and 30 minutes without one end the
// session with a session.end entry by mirror itself.
func TestSessionIdle(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	_, id := f.session(t, UserPort, "dev", strongPassword)
	for range 3 {
		f.clock.advance(29 * time.Minute)
		if _, err := f.check(UserPort, id); err != nil {
			t.Fatalf("session used every 29 minutes: %v", err)
		}
	}
	// A second request within the minute writes no new last use, and the session still holds.
	f.clock.advance(30 * time.Second)
	if _, err := f.check(UserPort, id); err != nil {
		t.Fatal(err)
	}
	f.rec.start(0)
	f.clock.advance(30 * time.Minute)
	var ended *SessionEndedError
	if _, err := f.check(UserPort, id); !errors.As(err, &ended) || ended.Reason != EndIdle ||
		!errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("after 30 minutes without a request: %v", err)
	}
	if n := len(f.sessionsOf(t, dev.ID)); n != 0 {
		t.Errorf("%d sessions after the idle timeout", n)
	}
	wantEntry(t, f.rec.records, KindSessionEnd, "system", Note{"reason", "idle"}, userNote(dev))
	if _, err := f.check(UserPort, id); errors.As(err, &ended) || !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("an ended session again: %v", err)
	}
	if !strings.Contains(ended.Error(), "idle timeout") {
		t.Errorf("message %q", ended.Error())
	}
}

// TestSessionMaxAge checks auth.max_session_age: a session in use ends 12 hours after its login, and a setting
// lowered after the login counts too.
func TestSessionMaxAge(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.user(t, "dev", Developer)
	_, id := f.session(t, UserPort, "dev", strongPassword)
	for range 35 {
		f.clock.advance(20 * time.Minute)
		if _, err := f.check(UserPort, id); err != nil {
			t.Fatalf("session in use: %v", err)
		}
	}
	f.rec.start(0)
	f.clock.advance(20 * time.Minute)
	var ended *SessionEndedError
	if _, err := f.check(UserPort, id); !errors.As(err, &ended) || ended.Reason != EndMaxAge {
		t.Fatalf("12 hours after the login: %v", err)
	}
	wantEntry(t, f.rec.records, KindSessionEnd, "system", Note{"reason", "max-age"})
	if !strings.Contains(ended.Error(), "longest lifetime") {
		t.Errorf("message %q", ended.Error())
	}

	_, id = f.session(t, UserPort, "dev", strongPassword)
	f.m.set.MaxSessionAge = 15 * time.Minute
	f.clock.advance(15 * time.Minute)
	if _, err := f.check(UserPort, id); !errors.As(err, &ended) || ended.Reason != EndMaxAge {
		t.Errorf("after the setting was lowered: %v", err)
	}
}

// TestBreakGlassSession checks the limits of the break-glass admin: 1 hour at most, 15 minutes idle.
func TestBreakGlassSession(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	secret, err := f.m.CreateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	p, id := f.session(t, AdminPort, BreakGlassName, secret.Reveal())
	if s := f.sessionsOf(t, p.ID); len(s) != 1 || !s[0].ExpiresAt.Equal(f.clock.t.Add(time.Hour)) {
		t.Fatalf("break-glass session %+v", s)
	}
	f.clock.advance(15 * time.Minute)
	var ended *SessionEndedError
	if _, err := f.check(AdminPort, id); !errors.As(err, &ended) || ended.Reason != EndIdle {
		t.Errorf("break-glass after 15 minutes: %v", err)
	}
	_, id = f.session(t, AdminPort, BreakGlassName, secret.Reveal())
	for range 4 {
		f.clock.advance(14 * time.Minute)
		if _, err := f.check(AdminPort, id); err != nil {
			t.Fatalf("break-glass in use: %v", err)
		}
	}
	f.clock.advance(4 * time.Minute)
	if _, err := f.check(AdminPort, id); !errors.As(err, &ended) || ended.Reason != EndMaxAge {
		t.Errorf("break-glass after 1 hour: %v", err)
	}
}

// TestSessionsEndOnChanges checks every forced end: a change of the password by the user or an admin, a change of
// the role, disabling the user, and a new break-glass secret end every session of the user on both ports, and the
// entry of the change counts them.
func TestSessionsEndOnChanges(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	admin := PersonActor(f.user(t, "admin", Admin))
	f.user(t, "sec", SecurityAdmin)
	next := "another long passphrase here"
	for _, c := range []struct {
		name string
		kind string
		op   func(p Person) error
	}{
		{"own password", KindUserSignInChange, func(p Person) error {
			return f.m.ChangePassword(f.ctx, PersonActor(p), strongPassword, next)
		}},
		{"reset password", KindUserSignInChange, func(p Person) error {
			return f.m.ResetPassword(f.ctx, admin, p.ID, strongPassword)
		}},
		{"role", KindUserChange, func(p Person) error { return f.m.SetRole(f.ctx, admin, p.ID, Admin) }},
		{"disable", KindUserDisable, func(p Person) error { return f.m.SetDisabled(f.ctx, admin, p.ID, true) }},
	} {
		pw := strongPassword
		if c.name == "reset password" {
			pw = next
		}
		p, user := f.session(t, UserPort, "sec", pw)
		_, adm := f.session(t, AdminPort, "sec", pw)
		f.rec.start(0)
		if err := c.op(p); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, id := range []SessionID{user, adm} {
			if _, err := f.check(UserPort, id); !errors.Is(err, ErrUnauthenticated) {
				t.Errorf("%s: a session still works: %v", c.name, err)
			}
		}
		wantEntry(t, f.rec.records, c.kind, "", Note{"sessions_ended", "2"})
	}
	secret, err := f.m.CreateBreakGlass(f.ctx, f.root)
	if err != nil {
		t.Fatal(err)
	}
	_, id := f.session(t, AdminPort, BreakGlassName, secret.Reveal())
	f.rec.start(0)
	if _, err := f.m.RotateBreakGlass(f.ctx, f.root); err != nil {
		t.Fatal(err)
	}
	if _, err := f.check(AdminPort, id); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a break-glass session after the rotation: %v", err)
	}
	wantEntry(t, f.rec.records, KindUserSignInChange, "", Note{"sessions_ended", "1"})
}

// TestSessionAfterRaceChange checks the user of a session as the user is now, for a change written past the Manager
// that did not end the session, as one that races with a request: a disabled user, and a role that no longer fits
// the admin port.
func TestSessionAfterRaceChange(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	p := f.user(t, "admin", Admin)
	_, id := f.session(t, AdminPort, "admin", strongPassword)
	for _, c := range []struct {
		name   string
		change func(a *store.Agreed) error
	}{
		{"disabled", func(a *store.Agreed) error { return a.SetUserDisabled(f.ctx, p.ID, true) }},
		{"developer", func(a *store.Agreed) error {
			if err := a.SetUserDisabled(f.ctx, p.ID, false); err != nil {
				return err
			}
			return a.SetUserRole(f.ctx, p.ID, string(Developer))
		}},
	} {
		if err := f.st.WriteAgreed(f.ctx, c.change); err != nil {
			t.Fatal(err)
		}
		if _, err := f.check(AdminPort, id); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// wantEntry checks that recs hold an entry of kind whose actor is actor, when actor is not empty, with the notes.
func wantEntry(t *testing.T, recs []Record, kind, actor string, notes ...Note) {
	t.Helper()
	for _, r := range recs {
		if r.Kind != kind || (actor != "" && r.Actor.Name() != actor) {
			continue
		}
		ok := true
		for _, n := range notes {
			ok = ok && slices.Contains(r.Notes, n)
		}
		if ok {
			holdsNoSecret(t, kind, r)
			return
		}
	}
	t.Errorf("no entry %s by %q with %v in %+v", kind, actor, notes, recs)
}

// TestSessionReadFails checks that a database that cannot be read while a session is checked refuses the request
// as unavailable, never as a missing session and never as a success.
func TestSessionReadFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.user(t, "dev", Developer)
	_, id := f.session(t, UserPort, "dev", strongPassword)
	f.clock.advance(5 * time.Minute)
	sweep(t, "CheckSession", func(ctx context.Context) error {
		_, err := f.m.CheckSession(ctx, Origin{Port: UserPort, Address: testAddr}, id.Reveal())
		if err != nil && !errors.Is(err, ErrUnavailable) {
			t.Errorf("CheckSession with a failing database: %v, want ErrUnavailable", err)
		}
		return err
	})
	f.clock.advance(time.Hour)
	sweep(t, "CheckSession of an idle session", func(ctx context.Context) error {
		_, err := f.m.CheckSession(ctx, Origin{Port: UserPort, Address: testAddr}, id.Reveal())
		if errors.Is(err, ErrUnavailable) {
			return err
		}
		var ended *SessionEndedError
		if !errors.As(err, &ended) {
			t.Errorf("idle session: %v", err)
		}
		return nil
	})
}
