// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// TestLogout checks that a logout ends the session of its port only, with a logout entry by its user, and that an
// id of the other port, an unknown id, and a malformed one end nothing.
func TestLogout(t *testing.T) {
	f := newFixture(t)
	p := f.user(t, "admin", Admin)
	_, user := f.session(t, UserPort, "admin", strongPassword)
	_, admin := f.session(t, AdminPort, "admin", strongPassword)
	from := Origin{Port: UserPort, Address: testAddr}
	f.rec.start(0)
	for _, raw := range []string{admin.Reveal(), "x", strings.Repeat("A", 42) + "E"} {
		if err := f.m.Logout(f.ctx, from, raw); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("logout of %q on the user port: %v", raw, err)
		}
	}
	if err := f.m.Logout(f.ctx, Origin{Port: RepositoryPort, Address: testAddr}, user.Reveal()); !errors.Is(err,
		ErrUnauthenticated) {
		t.Errorf("logout on the repository port: %v", err)
	}
	if f.rec.calls != 0 || len(f.sessionsOf(t, p.ID)) != 2 {
		t.Fatalf("refused logouts wrote %d entries", f.rec.calls)
	}
	if err := f.m.Logout(f.ctx, from, user.Reveal()); err != nil {
		t.Fatal(err)
	}
	wantEntry(t, f.rec.records, KindLogout, userNote(p).Value, Note{"session_port", "user"})
	if _, err := f.check(UserPort, user); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the session after its logout: %v", err)
	}
	if _, err := f.check(AdminPort, admin); err != nil {
		t.Errorf("the session of the other port after a logout: %v", err)
	}
	if err := f.m.Logout(f.ctx, from, user.Reveal()); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a second logout: %v", err)
	}
}

// TestEndSessions checks who ends sessions: the person of a session their own, an admin and an operator on the host
// those of any user, and nobody else; each end writes a session.end entry, and ending no session writes nothing.
func TestEndSessions(t *testing.T) {
	f := newFixture(t)
	adminP := f.user(t, "admin", Admin)
	dev := f.user(t, "dev", Developer)
	other := PersonActor(f.user(t, "other", SecurityAdmin))
	admin := PersonActor(adminP)
	f.session(t, UserPort, "dev", strongPassword)
	f.session(t, UserPort, "dev", strongPassword)
	if _, err := f.m.EndSessions(f.ctx, other, dev.ID); !errors.Is(err, ErrForbidden) {
		t.Errorf("a security admin ends the sessions of another user: %v", err)
	}
	f.rec.start(0)
	if n, err := f.m.EndSessions(f.ctx, PersonActor(dev), dev.ID); err != nil || n != 2 {
		t.Fatalf("own sessions: %d, %v", n, err)
	}
	wantEntry(t, f.rec.records, KindSessionEnd, userNote(dev).Value, Note{"reason", "own"},
		Note{"sessions_ended", "2"})
	f.rec.start(0)
	if n, err := f.m.EndSessions(f.ctx, admin, dev.ID); err != nil || n != 0 || f.rec.calls != 0 {
		t.Errorf("no session to end: %d, %v, %d entries", n, err, f.rec.calls)
	}
	f.session(t, UserPort, "dev", strongPassword)
	for _, by := range []Actor{admin, f.root} {
		f.session(t, UserPort, "dev", strongPassword)
		f.rec.start(0)
		if n, err := f.m.EndSessions(f.ctx, by, dev.ID); err != nil || n == 0 {
			t.Errorf("%s ends the sessions of dev: %d, %v", by.Name(), n, err)
		}
		wantEntry(t, f.rec.records, KindSessionEnd, by.Name(), Note{"reason", "admin"}, userNote(dev))
	}
	if _, err := f.m.EndSessions(f.ctx, admin, 99); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("sessions of an unknown user: %v", err)
	}
}

// TestEndOneSession checks the list of sessions and the end of one session by its reference.
func TestEndOneSession(t *testing.T) {
	f := newFixture(t)
	admin := PersonActor(f.user(t, "admin", Admin))
	dev := f.user(t, "dev", Developer)
	reader := PersonActor(f.user(t, "reader", Reader))
	_, keep := f.session(t, UserPort, "dev", strongPassword)
	f.clock.advance(time.Minute)
	_, end := f.session(t, UserPort, "dev", strongPassword)
	f.clock.advance(time.Minute)
	if _, err := f.check(UserPort, keep); err != nil {
		t.Fatal(err)
	}
	list, err := f.m.Sessions(f.ctx, PersonActor(dev), dev.ID)
	if err != nil || len(list) != 2 || list[0].Port != UserPort || !list[0].LastSeen.Equal(f.clock.t) ||
		!list[1].LastSeen.IsZero() {
		t.Fatalf("own sessions %+v, %v", list, err)
	}
	for _, c := range []struct {
		by Actor
		id int64
	}{{reader, dev.ID}, {reader, 0}, {PersonActor(dev), 0}} {
		if _, err := f.m.Sessions(f.ctx, c.by, c.id); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s lists the sessions of %d: %v", c.by.Name(), c.id, err)
		}
	}
	if all, err := f.m.Sessions(f.ctx, admin, 0); err != nil || len(all) != 2 {
		t.Errorf("every session: %+v, %v", all, err)
	}
	endOneSession(t, f, endCase{admin: admin, reader: reader, dev: PersonActor(dev), list: list, keep: keep,
		end: end})
}

// endCase is the state of TestEndOneSession: the actors, the sessions of dev, and the ids of the session to keep
// and the session to end.
type endCase struct {
	admin, reader, dev Actor
	list               []SessionInfo
	keep, end          SessionID
}

// endOneSession ends the second session of c.list by its reference, as an admin, after a reader was refused, and
// the first as its own user.
func endOneSession(t *testing.T, f *fixture, c endCase) {
	t.Helper()
	admin, reader, dev, list, keep, end := c.admin, c.reader, c.dev, c.list, c.keep, c.end
	ref := list[1].Ref
	if err := f.m.EndSession(f.ctx, reader, ref); !errors.Is(err, ErrForbidden) {
		t.Errorf("a reader ends the session of another user: %v", err)
	}
	f.rec.start(0)
	if err := f.m.EndSession(f.ctx, admin, ref); err != nil {
		t.Fatal(err)
	}
	wantEntry(t, f.rec.records, KindSessionEnd, admin.Name(), Note{"session", ref}, Note{"reason", "admin"})
	if _, err := f.check(UserPort, end); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the ended session: %v", err)
	}
	if _, err := f.check(UserPort, keep); err != nil {
		t.Errorf("the other session: %v", err)
	}
	if err := f.m.EndSession(f.ctx, admin, ref); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("end an ended session: %v", err)
	}
	if err := f.m.EndSession(f.ctx, dev, list[0].Ref); err != nil {
		t.Errorf("end one's own session: %v", err)
	}
}

// TestSessionOnlyRefusesTokens checks the guard of docs/concepts/08-api.md, "Users, tokens, and sessions": the
// actions on one's own password, sessions, and tokens need the person of a session, and a token of that person,
// personal or machine, is refused with ErrForbidden, as is every action on the sessions of others.
func TestSessionOnlyRefusesTokens(t *testing.T) {
	f := newFixture(t)
	adminP := f.user(t, "admin", Admin)
	admin := PersonActor(adminP).From(Origin{Port: AdminPort, Address: testAddr})
	personal := f.token(t, admin, TokenRequest{Kind: APIToken, Name: "script", Port: AdminPort,
		Scopes: []Scope{PackagesRead, StatusRead, AuditRead}})
	machine := f.token(t, admin, TokenRequest{Kind: APIToken, Name: "siem", Machine: true,
		Scopes: []Scope{StatusRead, MirrorsWrite, CacheWrite}})
	own := f.token(t, admin, TokenRequest{Kind: PullToken, Name: "laptop"})
	f.session(t, AdminPort, "admin", strongPassword)
	for _, tk := range []IssuedToken{personal, machine} {
		by, err := f.m.Authenticate(f.ctx, tk.Secret.Reveal())
		if err != nil {
			t.Fatal(err)
		}
		f.rec.start(0)
		for name, op := range map[string]func() error{
			"SessionPerson":  func() error { _, err := SessionPerson(by); return err },
			"ChangePassword": func() error { return f.m.ChangePassword(f.ctx, by, strongPassword, wrongPassword) },
			"CreateToken": func() error {
				_, err := f.m.CreateToken(f.ctx, by, TokenRequest{Kind: PullToken, Name: "x"})
				return err
			},
			"RotateToken": func() error { _, err := f.m.RotateToken(f.ctx, by, own.ID); return err },
			"RevokeToken": func() error { return f.m.RevokeToken(f.ctx, by, own.ID) },
			"EndSessions": func() error { _, err := f.m.EndSessions(f.ctx, by, adminP.ID); return err },
			"Sessions":    func() error { _, err := f.m.Sessions(f.ctx, by, adminP.ID); return err },
			"EndSession":  func() error { return f.m.EndSession(f.ctx, by, "0000000000000000") },
			"SetRole":     func() error { return f.m.SetRole(f.ctx, by, adminP.ID, Reader) },
			"CreateUser": func() error {
				_, err := f.m.CreateUser(f.ctx, by, NewUser{Name: "x", Role: Reader, Password: strongPassword})
				return err
			},
		} {
			if err := op(); !errors.Is(err, ErrForbidden) {
				t.Errorf("%s with token %s: %v, want ErrForbidden", name, tk.Name, err)
			}
		}
		if f.rec.calls != 0 {
			t.Errorf("token %s wrote %d entries", tk.Name, f.rec.calls)
		}
	}
	if _, err := SessionPerson(f.root); !errors.Is(err, ErrForbidden) {
		t.Errorf("an operator on the host as the person of a session: %v", err)
	}
	if p, err := SessionPerson(admin); err != nil || p.ID != adminP.ID {
		t.Errorf("SessionPerson of a session = %+v, %v", p, err)
	}
}

// TestSweepSessions checks that the sweep ends the sessions past their idle timeout or lifetime, each with its
// entry by mirror itself, and keeps the others.
func TestSweepSessions(t *testing.T) {
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	_, idle := f.session(t, UserPort, "dev", strongPassword)
	f.clock.advance(20 * time.Minute)
	_, live := f.session(t, UserPort, "dev", strongPassword)
	f.clock.advance(15 * time.Minute)
	f.rec.start(0)
	if n, err := f.m.SweepSessions(f.ctx); err != nil || n != 1 {
		t.Fatalf("SweepSessions = %d, %v", n, err)
	}
	wantEntry(t, f.rec.records, KindSessionEnd, "system", Note{"reason", "idle"}, userNote(dev))
	if _, err := f.check(UserPort, live); err != nil {
		t.Errorf("a live session after the sweep: %v", err)
	}
	if _, err := f.check(UserPort, idle); errors.As(err, new(*SessionEndedError)) || err == nil {
		t.Errorf("the swept session: %v", err)
	}
	f.rec.start(1)
	f.clock.advance(time.Hour)
	if n, err := f.m.SweepSessions(f.ctx); !errors.Is(err, ErrUnavailable) || n != 0 {
		t.Errorf("a sweep whose entry fails: %d, %v", n, err)
	}
	if len(f.sessionsOf(t, dev.ID)) != 1 {
		t.Error("a sweep without its entry ended the session")
	}
}

func TestSessionSettings(t *testing.T) {
	for _, edit := range []func(*Settings){
		func(s *Settings) { s.MaxSessionAge = 14 * time.Minute },
		func(s *Settings) { s.MaxSessionAge = 13 * time.Hour },
		func(s *Settings) { s.IdleTimeout = 4 * time.Minute },
		func(s *Settings) { s.IdleTimeout = 31 * time.Minute },
	} {
		s := DefaultSettings()
		edit(&s)
		if err := s.check(); err == nil {
			t.Errorf("settings %+v pass", s)
		}
	}
}
