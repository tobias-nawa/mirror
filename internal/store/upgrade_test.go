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

// schema8 returns a database of schema version 8 with the statements run, closed, and the paths to open it.
func schema8(t *testing.T, stmts ...string) (path, key string) {
	t.Helper()
	return schemaAt(t, 8, stmts...)
}

// schemaAt returns a database of schema version n with the statements run, closed, and the paths to open it.
func schemaAt(t *testing.T, n int, stmts ...string) (path, key string) {
	t.Helper()
	s, dir := rawStore(t)
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.migrate(context.Background(), ms[:n], testOptions); err != nil {
		t.Fatal(err)
	}
	for _, q := range stmts {
		if _, err := s.db.writable.Exec(q); err != nil {
			t.Fatalf("%s in schema version %d: %v", q, n, err)
		}
	}
	path = s.path
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return path, filepath.Join(dir, "database.key")
}

const v8Entry = " (id, level, scope, package, version, reason, created_by, created_at) VALUES "

// TestUpgradeRebuildsPolicyEntries opens a database of schema version 8, whose deny and allow entries have no guard
// triggers, no package type, and ids that a later entry could take again, with entries on package types. The
// upgrade keeps them with their ids and their type; from then on an entry is never changed, a new one gets an id
// above every id so far, and the count of entry changes starts at 0.
func TestUpgradeRebuildsPolicyEntries(t *testing.T) {
	ctx := context.Background()
	path, key := schema8(t,
		"INSERT INTO deny_entries"+v8Entry+"(7, 'type', 'npm', 'axios', '1.14.1', 'r', 'system', 1)",
		"INSERT INTO allow_entries"+v8Entry+"(7, 'type', 'pypi', 'requests', NULL, 'r', 'system', 1)")
	up, err := Open(path, key, testOptions)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	defer mustClose(t, up)
	if up.EntryChanges() != 0 {
		t.Errorf("count of entry changes %d after the upgrade", up.EntryChanges())
	}
	for _, c := range []struct {
		list EntryList
		typ  string
	}{{DenyEntries, "npm"}, {AllowEntries, "pypi"}} {
		got, err := up.PolicyEntries(ctx, c.list, "", "")
		if err != nil || len(got) != 1 || got[0].ID != 7 || got[0].Type != c.typ {
			t.Errorf("list %d after the upgrade: %+v, %v", c.list, got, err)
		}
		table, _ := c.list.table()
		if _, err := up.db.writable.Exec("UPDATE " + table + " SET reason = 'x'"); err == nil ||
			!strings.Contains(err.Error(), "never changed") {
			t.Errorf("a change of list %d after the upgrade: %v", c.list, err)
		}
		e := sampleEntry(LevelType, c.typ, "next", "")
		e.Type = c.typ
		if err := write(up, func(ctx context.Context, a *Agreed) error {
			if err := a.RemovePolicyEntry(ctx, c.list, 7); err != nil {
				return err
			}
			e, err = a.AddPolicyEntry(ctx, c.list, e)
			return err
		}); err != nil || e.ID != 8 {
			t.Errorf("list %d: the next entry has id %d, %v", c.list, e.ID, err)
		}
	}
}

// TestUpgradeRefusesMirrorEntryWithoutType: an entry on a mirror from schema version 8 has no package type, and no
// build wrote one. The upgrade stops and names the constraint instead of reading it by the rules of a guessed type.
func TestUpgradeRefusesMirrorEntryWithoutType(t *testing.T) {
	path, key := schema8(t, "INSERT INTO deny_entries"+v8Entry+"(1, 'mirror', 'm', 'axios', NULL, 'r', 'system', 1)")
	if s, err := Open(path, key, testOptions); err == nil || !strings.Contains(err.Error(), "entry_has_package_type") {
		if s != nil {
			mustClose(t, s)
		}
		t.Errorf("upgrade with an entry on a mirror: %v", err)
	}
}

// TestUpgradeRefusesExemptionWithoutType: schema version 9 had no writer for exemptions, so a row from it has no
// known package type, and the upgrade stops with the name of the constraint.
func TestUpgradeRefusesExemptionWithoutType(t *testing.T) {
	path, key := schema8(t, "INSERT INTO exemptions (mirror, package, version, owner, reason, expires_at, "+
		"requested_by, approved_by, approved_at) VALUES ('m', 'axios', '1.0.0', 'o', 'r', 9, 'system', 'system', 1)")
	if s, err := Open(path, key, testOptions); err == nil || !strings.Contains(err.Error(), "exemption_has_package_type") {
		if s != nil {
			mustClose(t, s)
		}
		t.Errorf("upgrade with an exemption: %v", err)
	}
}

// TestUpgradeRefusesReleaseWithoutType: schema version 14 had no writer for malware releases, so a row from it has
// no known package type, and the upgrade stops with the name of the constraint.
func TestUpgradeRefusesReleaseWithoutType(t *testing.T) {
	path, key := schemaAt(t, 14, "INSERT INTO malware_releases (mirror, package, version, owner, reason, expires_at, "+
		"released_by, released_at) VALUES ('m', 'evil', '1.0.0', 'o', 'r', 9, 'alice', 1)")
	s, err := Open(path, key, testOptions)
	if err == nil || !strings.Contains(err.Error(), "malware_release_has_package_type") {
		if s != nil {
			mustClose(t, s)
		}
		t.Errorf("upgrade with a release: %v", err)
	}
}

// v13Setting inserts a setting of schema version 13, which has no package type.
const v13Setting = "INSERT INTO settings (key, value, reason, owner, changed_by, changed_at) VALUES "

// TestUpgradeGivesMirrorRowsTheirType: the rows of a mirror added through the API in schema version 13 get the
// package type of their row mirrors.<name>.type; a row under mirrors. without such a row stops the upgrade.
func TestUpgradeGivesMirrorRowsTheirType(t *testing.T) {
	path, key := schemaAt(t, 13,
		v13Setting+"('mirrors.api.type', '\"npm\"', '', '', 'token:t', 1)",
		v13Setting+"('mirrors.api.upstream', '\"https://registry.example/\"', '', '', 'token:t', 1)",
		v13Setting+"('policy.cooldown', '\"3d\"', '', '', 'token:t', 1)")
	up, err := Open(path, key, testOptions)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	defer mustClose(t, up)
	rows, err := up.Settings(context.Background())
	if err != nil || len(rows) != 3 {
		t.Fatalf("rows %+v, %v", rows, err)
	}
	for _, r := range rows {
		if want := map[bool]string{true: "npm", false: ""}[strings.HasPrefix(r.Key, "mirrors.")]; r.MirrorType != want {
			t.Errorf("%s has the type %q, want %q", r.Key, r.MirrorType, want)
		}
	}
	path, key = schemaAt(t, 13, v13Setting+"('mirrors.lone.cache.mode', '\"keep\"', '', '', 'token:t', 1)")
	if s, err := Open(path, key, testOptions); err == nil || !strings.Contains(err.Error(), "package type") {
		if s != nil {
			mustClose(t, s)
		}
		t.Errorf("upgrade with a mirror row without a type: %v", err)
	}
}
