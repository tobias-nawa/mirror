// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestUpgradeWithAlertsWriteToken opens a database of schema version 5 that holds a token with alerts.write, as an
// older build wrote it. The upgrade succeeds and keeps the row, because no migration rewrites a record
// (decision 0030); internal/auth refuses such a token when it is used or rotated. A new token with the scope is
// refused.
func TestUpgradeWithAlertsWriteToken(t *testing.T) {
	s, dir := rawStore(t)
	ctx := context.Background()
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(ctx, ms[:5], testOptions); err != nil {
		t.Fatal(err)
	}
	owner := createUser(t, s, localUser("alice", "admin"))
	old := []Token{sampleToken("m1", 0, "api", "alerts.write"), sampleToken("p1", owner, "api", "alerts.write")}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		for _, tk := range old {
			if err := a.CreateToken(ctx, tk); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("a token with alerts.write in schema version 5: %v", err)
	}
	path := s.path
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	up, err := Open(path, filepath.Join(dir, "database.key"), testOptions)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	defer mustClose(t, up)
	if v := schemaVersion(t, up); v != len(ms) {
		t.Errorf("schema version %d after the upgrade, want %d", v, len(ms))
	}
	for _, tk := range old {
		got, err := up.Token(ctx, tk.ID)
		if err != nil || !slices.Equal(got.Scopes, []string{"alerts.write"}) {
			t.Errorf("token %s after the upgrade: %v, %v", tk.ID, got.Scopes, err)
		}
	}
	err = write(up, func(ctx context.Context, a *Agreed) error {
		return a.CreateToken(ctx, sampleToken("m2", 0, "api", "alerts.write"))
	})
	if err == nil || !strings.Contains(err.Error(), "no token holds alerts.write") {
		t.Errorf("a new token with alerts.write after the upgrade: %v", err)
	}
}

// TestUpgradeAddsTheReadScopes opens databases of schema versions 6 and 7, which refuse the read scopes, and checks
// that the upgrade keeps their tokens, takes settings.read, users.read, and tokens.read, and still refuses a scope
// that no token holds.
func TestUpgradeAddsTheReadScopes(t *testing.T) {
	for _, from := range []int{6, 7} {
		t.Run(strconv.Itoa(from), func(t *testing.T) { upgradeAddsTheReadScopes(t, from) })
	}
}

func upgradeAddsTheReadScopes(t *testing.T, from int) {
	s, dir := rawStore(t)
	ctx := context.Background()
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(ctx, ms[:from], testOptions); err != nil {
		t.Fatal(err)
	}
	create := func(st *Store, tk Token) error {
		return write(st, func(ctx context.Context, a *Agreed) error { return a.CreateToken(ctx, tk) })
	}
	if err := create(s, sampleToken("m1", 0, "api", "audit.read")); err != nil {
		t.Fatal(err)
	}
	if err := create(s, sampleToken("m2", 0, "api", "users.read")); err == nil {
		t.Fatalf("schema version %d took users.read", from)
	}
	path := s.path
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	up, err := Open(path, filepath.Join(dir, "database.key"), testOptions)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	defer mustClose(t, up)
	if got, err := up.Token(ctx, "m1"); err != nil || !slices.Equal(got.Scopes, []string{"audit.read"}) {
		t.Errorf("the old token after the upgrade: %v, %v", got.Scopes, err)
	}
	for i, scope := range []string{"settings.read", "users.read", "tokens.read"} {
		if err := create(up, sampleToken("n"+strconv.Itoa(i), 0, "api", scope)); err != nil {
			t.Errorf("%s after the upgrade: %v", scope, err)
		}
	}
	for i, scope := range []string{"users.write", "alerts.write", "made.up"} {
		if err := create(up, sampleToken("x"+strconv.Itoa(i), 0, "api", scope)); err == nil {
			t.Errorf("%s after the upgrade: no error", scope)
		}
	}
}

// TestUpgradeGuardsPolicyEntries opens a database of schema version 8, whose deny and allow entries have no guard
// triggers, with one entry in each list. The upgrade keeps both, and from then on an entry is never changed.
func TestUpgradeGuardsPolicyEntries(t *testing.T) {
	s, dir := rawStore(t)
	ctx := context.Background()
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(ctx, ms[:8], testOptions); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"deny_entries", "allow_entries"} {
		if _, err := s.db.writable.Exec("INSERT INTO " + table + " (level, scope, package, version, reason, " +
			"created_by, created_at) VALUES ('type', 'npm', 'axios', '1.14.1', 'r', 'system', 1)"); err != nil {
			t.Fatalf("an entry in schema version 8: %v", err)
		}
	}
	path := s.path
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	up, err := Open(path, filepath.Join(dir, "database.key"), testOptions)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	defer mustClose(t, up)
	for _, list := range []EntryList{DenyEntries, AllowEntries} {
		if got, err := up.PolicyEntries(ctx, list, "", ""); err != nil || len(got) != 1 || got[0].Package != "axios" {
			t.Errorf("list %d after the upgrade: %+v, %v", list, got, err)
		}
		table, _ := list.table()
		if _, err := up.db.writable.Exec("UPDATE " + table + " SET reason = 'x'"); err == nil ||
			!strings.Contains(err.Error(), "never changed") {
			t.Errorf("a change of list %d after the upgrade: %v", list, err)
		}
	}
}
