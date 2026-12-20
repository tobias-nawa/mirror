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
	_, err := s.db.writable.Exec("INSERT INTO users (name, role, kind, password_hash, disabled, created_at, password_disabled) " +
		"VALUES ('carol', 'reader', 'local', x'01', 0, 1, 1)")
	if err == nil || !strings.Contains(err.Error(), "password that works") {
		t.Errorf("a new user with a disabled password: %v", err)
	}
}
