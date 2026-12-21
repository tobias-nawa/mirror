// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
)

func sampleSession(id string, user int64, port string) Session {
	return Session{IDSHA256: sha256.Sum256([]byte(id)), UserID: user, Port: port, CreatedAt: created,
		ExpiresAt: created.Add(12 * time.Hour)}
}

func createSession(t *testing.T, s *Store, v Session) {
	t.Helper()
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.CreateSession(ctx, v) }); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
}

// TestSessionLifecycle stores a session, records its last request on this node, reads it back, and ends it.
func TestSessionLifecycle(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	id := createUser(t, s, localUser("alice", "admin"))
	one, two := sampleSession("one", id, SessionUserPort), sampleSession("two", id, SessionAdminPort)
	two.CreatedAt = created.Add(time.Minute)
	createSession(t, s, two)
	createSession(t, s, one)

	got, err := s.Session(ctx, one.IDSHA256)
	if err != nil || got != one {
		t.Fatalf("Session = %+v, %v; want %+v", got, err, one)
	}
	seen := created.Add(5 * time.Minute)
	for _, at := range []time.Time{seen, created.Add(time.Minute)} {
		if err := s.SessionSeen(ctx, one.IDSHA256, at); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Session(ctx, one.IDSHA256); err != nil || !got.LastSeen.Equal(seen) {
		t.Errorf("last request %v, %v; want %v: an earlier time never moves it back", got.LastSeen, err, seen)
	}
	all, err := s.Sessions(ctx)
	if err != nil || len(all) != 2 || all[0].IDSHA256 != one.IDSHA256 || all[1].Port != SessionAdminPort {
		t.Fatalf("Sessions = %+v, %v", all, err)
	}
	endSession(t, s, one, seen)
}

// endSession ends session one twice: the first end deletes it with its last request, the second finds nothing.
func endSession(t *testing.T, s *Store, one Session, seen time.Time) {
	t.Helper()
	ctx := context.Background()
	var ended bool
	err := write(s, func(ctx context.Context, a *Agreed) error {
		var err error
		ended, err = a.EndSession(ctx, one.IDSHA256)
		return err
	})
	if err != nil || !ended {
		t.Fatalf("EndSession = %v, %v", ended, err)
	}
	if _, err := s.Session(ctx, one.IDSHA256); !errors.Is(err, ErrNotFound) {
		t.Errorf("an ended session: %v, want ErrNotFound", err)
	}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		var err error
		ended, err = a.EndSession(ctx, one.IDSHA256)
		return err
	})
	if err != nil || ended {
		t.Errorf("EndSession of an ended session = %v, %v; want false", ended, err)
	}
	// The last request of an ended session is not recorded.
	if err := s.SessionSeen(ctx, one.IDSHA256, seen); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.writable.QueryRow("SELECT count(*) FROM session_last_seen").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d rows of session_last_seen, %v; want 0", n, err)
	}
}

// TestSessionRefused checks the sessions that the store refuses before the database sees them.
func TestSessionRefused(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	id := createUser(t, s, localUser("alice", "admin"))
	good := sampleSession("x", id, SessionUserPort)
	for _, c := range []struct {
		name string
		edit func(*Session)
		want string
	}{
		{"no hash", func(v *Session) { v.IDSHA256 = [32]byte{} }, "hash of its id"},
		{"no user", func(v *Session) { v.UserID = 0 }, "needs a user"},
		{"other port", func(v *Session) { v.Port = "repository" }, "user or admin port"},
		{"ends at the login", func(v *Session) { v.ExpiresAt = v.CreatedAt }, "end after"},
		{"last request", func(v *Session) { v.LastSeen = created }, "no last request"},
		{"year 0", func(v *Session) { v.CreatedAt = time.Time{}.AddDate(-1, 0, 0) }, "login time"},
		{"year 10000", func(v *Session) { v.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }, "end of a"},
		{"unknown user", func(v *Session) { v.UserID = 99 }, "FOREIGN KEY"},
	} {
		v := good
		c.edit(&v)
		err := write(s, func(ctx context.Context, a *Agreed) error { return a.CreateSession(ctx, v) })
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
	createSession(t, s, good)
	err := write(s, func(ctx context.Context, a *Agreed) error { return a.CreateSession(ctx, good) })
	if err == nil || !strings.Contains(err.Error(), "never replaced") {
		t.Errorf("the same session twice: %v", err)
	}
	if err := s.SessionSeen(context.Background(), good.IDSHA256, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Error("a last request in the year 10000")
	}
}

// TestSessionReadsFail checks that a database that cannot be read gives an error, never an empty answer.
func TestSessionReadsFail(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	id := createUser(t, s, localUser("alice", "admin"))
	v := sampleSession("x", id, SessionUserPort)
	createSession(t, s, v)
	sweep(t, "Session", func(ctx context.Context) error {
		_, err := s.Session(ctx, v.IDSHA256)
		return err
	})
	sweep(t, "Sessions", func(ctx context.Context) error {
		_, err := s.Sessions(ctx)
		return err
	})
	sweep(t, "SessionSeen", func(ctx context.Context) error { return s.SessionSeen(ctx, v.IDSHA256, created) })
	sweep(t, "EndSession", func(ctx context.Context) error {
		return s.WriteAgreed(ctx, func(a *Agreed) error {
			_, err := a.EndSession(ctx, v.IDSHA256)
			return err
		})
	})
}

// TestPasswordDisabled checks the mark of a password disabled after failed logins: set for a local or break-glass
// user, cleared by a new hash, never on an OIDC user or a new user.
func TestPasswordDisabled(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	id := createUser(t, s, localUser("alice", "admin"))
	oidcID := createUser(t, s, User{Name: "bob", Role: "admin", Kind: UserOIDC, OIDCIssuer: "i", OIDCSubject: "s",
		CreatedAt: created})
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.DisablePassword(ctx, id) }); err != nil {
		t.Fatal(err)
	}
	if u, err := s.User(ctx, id); err != nil || !u.PasswordDisabled {
		t.Fatalf("after DisablePassword: %+v, %v", u, err)
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error {
		return a.SetPasswordHash(ctx, id, "$new", true)
	}); err != nil {
		t.Fatal(err)
	}
	if u, err := s.User(ctx, id); err != nil || u.PasswordDisabled {
		t.Errorf("a new hash keeps the mark: %+v, %v", u, err)
	}
	for _, c := range []struct {
		name string
		fn   func(context.Context, *Agreed) error
		want string
	}{
		{"OIDC user", func(ctx context.Context, a *Agreed) error { return a.DisablePassword(ctx, oidcID) }, "OIDC"},
		{"unknown user", func(ctx context.Context, a *Agreed) error { return a.DisablePassword(ctx, 99) }, "not found"},
	} {
		if err := write(s, c.fn); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.DisablePassword(ctx, id) }); err != nil {
		t.Fatal(err)
	}
	_, err := s.db.writable.Exec("UPDATE users SET kind = 'oidc', password_hash = NULL, oidc_issuer = 'i', "+
		"oidc_subject = 't' WHERE id = ?", id)
	if err == nil || !strings.Contains(err.Error(), "OIDC") {
		t.Errorf("a user with a disabled password became an OIDC user: %v", err)
	}
	_, err = s.db.writable.Exec("INSERT INTO users (name, role, kind, password_hash, disabled, created_at, password_disabled) " +
		"VALUES ('carol', 'reader', 'local', x'01', 0, 1, 1)")
	if err == nil || !strings.Contains(err.Error(), "password that works") {
		t.Errorf("a new user with a disabled password: %v", err)
	}
}

// TestSessionSweeps checks the ends of many sessions in one statement: the sessions that are over by their end, their
// login time, or their last request, with the shorter limits of the break-glass admin, and the sessions of one kind
// of user. SessionsOf lists the sessions of a user, the newest first.
func TestSessionSweeps(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	alice := createUser(t, s, localUser("alice", "admin"))
	glass := createUser(t, s, User{Name: "break-glass", Role: "admin", Kind: UserBreakGlass,
		PasswordHash: "$hash", CreatedAt: created})
	at := func(m int) time.Time { return created.Add(time.Duration(m) * time.Minute) }
	sessions := map[string]Session{}
	for _, c := range []struct {
		id    string
		user  int64
		login int
		end   int
		seen  int
	}{
		{"expired", alice, 0, 60, 0}, {"old", alice, 10, 600, 100}, {"idle", alice, 50, 600, 70},
		{"live", alice, 90, 600, 115}, {"glass-idle", glass, 90, 150, 100}, {"glass-live", glass, 95, 150, 118},
	} {
		v := sampleSession(c.id, c.user, SessionAdminPort)
		v.CreatedAt, v.ExpiresAt = at(c.login), at(c.end)
		createSession(t, s, v)
		if c.seen > 0 {
			if err := s.SessionSeen(ctx, v.IDSHA256, at(c.seen)); err != nil {
				t.Fatal(err)
			}
		}
		sessions[c.id] = v
	}
	list, err := sessionsOf(s, alice)
	if err != nil || len(list) != 4 || list[0].IDSHA256 != sessions["live"].IDSHA256 {
		t.Fatalf("SessionsOf = %+v, %v", list, err)
	}
	// At minute 120: lifetime 100 minutes, idle 30 minutes; for the break-glass admin 60 and 15.
	cut := SessionCut{Now: at(120), CreatedBefore: at(20), IdleBefore: at(90), BreakGlassCreatedBefore: at(60),
		BreakGlassIdleBefore: at(105)}
	var n int64
	err = write(s, func(ctx context.Context, a *Agreed) error {
		n, err = a.EndSessionsOver(ctx, cut)
		return err
	})
	if err != nil || n != 4 {
		t.Fatalf("EndSessionsOver = %d, %v", n, err)
	}
	for id, v := range sessions {
		_, err := s.Session(ctx, v.IDSHA256)
		if live := id == "live" || id == "glass-live"; live != (err == nil) {
			t.Errorf("session %s: %v", id, err)
		}
	}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		n, err = a.EndSessionsOfKind(ctx, UserLocal)
		return err
	})
	if err != nil || n != 1 {
		t.Errorf("EndSessionsOfKind = %d, %v", n, err)
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error {
		_, err := a.EndSessionsOver(ctx, SessionCut{Now: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)})
		return err
	}); err == nil {
		t.Error("a sweep in the year 10000")
	}
	sweep(t, "SessionsOf", func(ctx context.Context) error {
		return s.WriteAgreed(ctx, func(a *Agreed) error {
			_, err := a.SessionsOf(ctx, alice)
			return err
		})
	})
	sweep(t, "EndSessionsOfKind", func(ctx context.Context) error {
		return s.WriteAgreed(ctx, func(a *Agreed) error {
			_, err := a.EndSessionsOfKind(ctx, UserLocal)
			return err
		})
	})
}

// sessionsOf reads the sessions of user id in a transaction of its own.
func sessionsOf(s *Store, id int64) ([]Session, error) {
	var out []Session
	err := write(s, func(ctx context.Context, a *Agreed) error {
		var err error
		out, err = a.SessionsOf(ctx, id)
		return err
	})
	return out, err
}

// TestUserByNameErrors checks that the errors of a lookup by name never hold the name, which may be a password.
func TestUserByNameErrors(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	name := "Secret-Typed-Into-Name-" + strings.Repeat("x", 4)
	if _, err := s.UserByName(context.Background(), name); !errors.Is(err, ErrNotFound) ||
		strings.Contains(strings.ToLower(err.Error()), strings.ToLower(name)) {
		t.Errorf("UserByName of an unknown name: %v", err)
	}
	createUser(t, s, localUser(name, "reader"))
	sweep(t, "UserByName", func(ctx context.Context) error {
		_, err := s.UserByName(ctx, name)
		if err != nil && strings.Contains(err.Error(), name) {
			t.Errorf("the error holds the name: %v", err)
		}
		return err
	})
}
