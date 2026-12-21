// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

var created = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func localUser(name, role string) User {
	return User{Name: name, Role: role, Kind: UserLocal, PasswordHash: PasswordHash("$hash$of$" + name),
		CreatedAt: created}
}

func createUser(t *testing.T, s *Store, u User) int64 {
	t.Helper()
	var id int64
	err := s.WriteAgreed(context.Background(), func(a *Agreed) error {
		var err error
		id, err = a.CreateUser(context.Background(), u)
		return err
	})
	if err != nil {
		t.Fatalf("CreateUser %s: %v", u.Name, err)
	}
	return id
}

func write(s *Store, fn func(context.Context, *Agreed) error) error {
	ctx := context.Background()
	return s.WriteAgreed(ctx, func(a *Agreed) error { return fn(ctx, a) })
}

func TestUserRoundTrip(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	id := createUser(t, s, localUser("alice", "admin"))
	oidc := User{Name: "bob", Role: "developer", Kind: UserOIDC, OIDCIssuer: "https://id.example",
		OIDCSubject: "sub-1", CreatedAt: created}
	bobID := createUser(t, s, oidc)

	u, err := s.User(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	want := localUser("alice", "admin")
	want.ID = id
	if fmt.Sprint(u) != fmt.Sprint(want) || u.PasswordHash != want.PasswordHash {
		t.Errorf("User = %+v, want %+v", u, want)
	}
	byName, err := s.UserByName(ctx, "ALICE")
	if err != nil || byName.ID != id {
		t.Errorf("UserByName ignores ASCII case: %v, %v", byName.ID, err)
	}
	b, err := s.User(ctx, bobID)
	if err != nil || b.PasswordHash != "" || b.OIDCSubject != "sub-1" {
		t.Errorf("OIDC user = %+v, %v", b, err)
	}
	all, err := s.Users(ctx)
	if err != nil || len(all) != 2 || all[0].ID != id {
		t.Errorf("Users = %d users, %v", len(all), err)
	}
	if _, err := s.User(ctx, 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	if _, err := s.UserByName(ctx, "carol"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown name: %v", err)
	}
}

// TestUserByOIDC checks that an OIDC user is found by the pair of issuer and subject only.
func TestUserByOIDC(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	createUser(t, s, localUser("alice", "admin"))
	bobID := createUser(t, s, User{Name: "bob", Role: "developer", Kind: UserOIDC, OIDCIssuer: "https://id.example",
		OIDCSubject: "sub-1", CreatedAt: created})
	if u, err := s.UserByOIDC(ctx, "https://id.example", "sub-1"); err != nil || u.ID != bobID {
		t.Errorf("UserByOIDC = %d, %v", u.ID, err)
	}
	for _, pair := range [][2]string{{"https://id.example", "sub-2"}, {"https://other.example", "sub-1"}} {
		if _, err := s.UserByOIDC(ctx, pair[0], pair[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("UserByOIDC %v: %v", pair, err)
		}
	}
}

// TestPasswordHashSealed checks that the column holds no plain hash, and that a sealed hash copied to another row
// does not open there.
func TestPasswordHashSealed(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	a := createUser(t, s, localUser("alice", "admin"))
	createUser(t, s, localUser("bob", "reader"))
	var raw []byte
	if err := s.db.writable.QueryRow("SELECT password_hash FROM users WHERE id = ?", a).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("$hash$of$alice")) {
		t.Fatal("the password hash is stored in plain text")
	}
	if _, err := s.db.writable.Exec("UPDATE users SET password_hash = ? WHERE name = 'bob'", raw); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserByName(ctx, "bob"); !errors.Is(err, ErrSealedField) {
		t.Errorf("a hash copied from another row: %v, want ErrSealedField", err)
	}
	if _, err := s.Users(ctx); !errors.Is(err, ErrSealedField) {
		t.Errorf("Users with a copied hash: %v, want ErrSealedField", err)
	}
	if _, err := s.db.writable.Exec("UPDATE users SET password_hash = x'02aa' WHERE name = 'bob'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserByName(ctx, "bob"); !errors.Is(err, ErrSealedField) {
		t.Errorf("a field of another format: %v, want ErrSealedField", err)
	}
}

// TestPasswordHashBindsID checks that a sealed hash belongs to the id of its row, not to the user name: a rename
// keeps the hash readable, and a hash moved to another row under the old name does not open.
func TestPasswordHashBindsID(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	a := createUser(t, s, localUser("alice", "admin"))
	createUser(t, s, localUser("bob", "reader"))
	if _, err := s.db.writable.Exec("UPDATE users SET name = 'carol' WHERE id = ?", a); err != nil {
		t.Fatal(err)
	}
	if u, err := s.UserByName(ctx, "carol"); err != nil || u.PasswordHash != "$hash$of$alice" {
		t.Fatalf("a renamed user: %v", err)
	}
	if _, err := s.db.writable.Exec(`UPDATE users SET name = 'alice',
		password_hash = (SELECT password_hash FROM users WHERE id = ?) WHERE name = 'bob'`, a); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserByName(ctx, "alice"); !errors.Is(err, ErrSealedField) {
		t.Errorf("a hash moved to another row under its old name: %v, want ErrSealedField", err)
	}
}

func TestUserCheck(t *testing.T) {
	s := newStore(t)
	for _, c := range []struct {
		name string
		edit func(*User)
		want string
	}{
		{"no name", func(u *User) { u.Name = "" }, "needs a name"},
		{"unknown kind", func(u *User) { u.Kind = "ldap" }, "has kind"},
		{"local without hash", func(u *User) { u.PasswordHash = "" }, "password hash"},
		{"OIDC with hash", func(u *User) { u.Kind = UserOIDC; u.OIDCIssuer = "i"; u.OIDCSubject = "s" },
			"password hash"},
		{"local with issuer", func(u *User) { u.OIDCIssuer = "i"; u.OIDCSubject = "s" }, "issuer"},
		{"no time", func(u *User) { u.CreatedAt = time.Time{} }, "time it was created"},
		{"year 10000", func(u *User) { u.CreatedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }, "year"},
		{"unknown role", func(u *User) { u.Role = "root" }, "CHECK"},
		{"break-glass reader", func(u *User) { u.Kind = UserBreakGlass; u.Role = "reader" }, "CHECK"},
	} {
		u := localUser("alice", "admin")
		c.edit(&u)
		err := write(s, func(ctx context.Context, a *Agreed) error { _, err := a.CreateUser(ctx, u); return err })
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
	createUser(t, s, localUser("alice", "admin"))
	err := write(s, func(ctx context.Context, a *Agreed) error {
		_, err := a.CreateUser(ctx, localUser("Alice", "reader"))
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "UNIQUE") {
		t.Errorf("a name that differs in case: %v", err)
	}
}

func TestUserChanges(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	id := createUser(t, s, localUser("alice", "admin"))
	oidcID := createUser(t, s, User{Name: "bob", Role: "admin", Kind: UserOIDC, OIDCIssuer: "i", OIDCSubject: "s",
		CreatedAt: created})
	// The break-glass admin is not counted among the enabled admins.
	createUser(t, s, User{Name: "glass", Role: "admin", Kind: UserBreakGlass, PasswordHash: "$g", CreatedAt: created})
	if _, err := s.db.writable.Exec("INSERT INTO sessions VALUES (x'"+strings.Repeat("ab", 32)+"', ?, 'user', 1, 2)",
		id); err != nil {
		t.Fatal(err)
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error { return applyChanges(ctx, a, id, oidcID) }); err != nil {
		t.Fatal(err)
	}
	u, err := s.User(ctx, id)
	if err != nil || u.Role != "reader" || u.PasswordHash != "$new" || !u.MustChangePassword {
		t.Errorf("after the changes: %+v, %v", u, err)
	}
	refuseChanges(t, s, id, oidcID)
}

// applyChanges disables the OIDC admin, changes the role and password of the local admin, ends its session, and
// enables the OIDC admin again, checking the count of enabled admins on the way.
func applyChanges(ctx context.Context, a *Agreed, id, oidcID int64) error {
	n, err := a.EnabledAdmins(ctx)
	if err != nil || n != 2 {
		return fmt.Errorf("EnabledAdmins = %d, %v; want 2", n, err)
	}
	if err := a.SetUserDisabled(ctx, oidcID, true); err != nil {
		return err
	}
	if n, err := a.EnabledAdmins(ctx); err != nil || n != 1 {
		return fmt.Errorf("EnabledAdmins after disable = %d, %v; want 1", n, err)
	}
	if err := a.SetUserRole(ctx, id, "reader"); err != nil {
		return err
	}
	if err := a.SetPasswordHash(ctx, id, "$new", true); err != nil {
		return err
	}
	if n, err := a.EndSessions(ctx, id); err != nil || n != 1 {
		return fmt.Errorf("EndSessions = %d, %v; want 1", n, err)
	}
	return a.SetUserDisabled(ctx, oidcID, false)
}

func refuseChanges(t *testing.T, s *Store, id, oidcID int64) {
	t.Helper()
	for _, c := range []struct {
		name string
		fn   func(context.Context, *Agreed) error
		want string
	}{
		{"role of unknown user", func(ctx context.Context, a *Agreed) error { return a.SetUserRole(ctx, 99, "admin") },
			"not found"},
		{"unknown role", func(ctx context.Context, a *Agreed) error { return a.SetUserRole(ctx, id, "root") }, "CHECK"},
		{"empty hash", func(ctx context.Context, a *Agreed) error { return a.SetPasswordHash(ctx, id, "", false) }, "empty"},
		{"hash of OIDC user", func(ctx context.Context, a *Agreed) error { return a.SetPasswordHash(ctx, oidcID, "$x", false) },
			"OIDC"},
		{"OIDC user must change", func(ctx context.Context, a *Agreed) error {
			_, err := a.CreateUser(ctx, User{Name: "o2", Role: "reader", Kind: UserOIDC, OIDCIssuer: "i",
				OIDCSubject: "s2", MustChangePassword: true, CreatedAt: created})
			return err
		}, "only a local account"},
		{"hash of unknown user", func(ctx context.Context, a *Agreed) error { return a.SetPasswordHash(ctx, 99, "$x", false) },
			"not found"},
	} {
		if err := write(s, c.fn); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
}

func TestPasswordHashRedacted(t *testing.T) {
	h := PasswordHash("$argon2id$secret")
	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("x", "h", h)
	j, err := json.Marshal(struct{ H PasswordHash }{h})
	if err != nil {
		t.Fatal(err)
	}
	text, _ := h.MarshalText()
	for _, out := range []string{fmt.Sprint(h), fmt.Sprintf("%#v %x %q %s", h, h, h, h), h.String(), h.GoString(),
		string(j), string(text), logged.String(), fmt.Sprintf("%+v", User{PasswordHash: h})} {
		if strings.Contains(out, "secret") {
			t.Errorf("printed the hash: %s", out)
		}
	}
}

// TestUserLanguage checks the language column: NULL means "browser", a known tag is stored, an unknown one is
// refused by the foreign key, and the rows of user_languages are put once.
func TestUserLanguage(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	id := createUser(t, s, localUser("alice", "admin"))
	if u, err := s.User(ctx, id); err != nil || u.Language != "" {
		t.Fatalf("a new user: language %q, %v; want empty", u.Language, err)
	}
	set := func(tag string) error {
		return write(s, func(ctx context.Context, a *Agreed) error { return a.SetUserLanguage(ctx, id, tag) })
	}
	if err := set("de"); err != nil {
		t.Fatal(err)
	}
	if u, err := s.User(ctx, id); err != nil || u.Language != "de" {
		t.Errorf("after de: %q, %v", u.Language, err)
	}
	if err := set("fr"); err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
		t.Errorf("an unknown tag: %v, want a foreign key error", err)
	}
	if err := set(""); err != nil {
		t.Fatal(err)
	}
	var null bool
	if err := s.db.writable.QueryRow("SELECT language IS NULL FROM users WHERE id = ?", id).Scan(&null); err != nil ||
		!null {
		t.Errorf("browser is stored as NULL: %v, %v", null, err)
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.SetUserLanguage(ctx, 99, "en") }); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown user: %v", err)
	}
	for stmt, want := range map[string]string{
		"INSERT OR REPLACE INTO user_languages VALUES ('en')":   "never replaced",
		"UPDATE user_languages SET tag = 'fr' WHERE tag = 'en'": "never changed",
		"DELETE FROM user_languages WHERE tag = 'de'":           "never deleted",
		"INSERT INTO user_languages VALUES ('de-AT')":           "CHECK",
	} {
		if _, err := s.db.writable.Exec(stmt); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", stmt, err, want)
		}
	}
}
