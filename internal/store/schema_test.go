// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestOpenAppliesTheSchema(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "mirror.db")
	key := writeKey(t, dir, "database.key")
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, path, key)
	if v := schemaVersion(t, s); v != len(ms) {
		t.Errorf("schema version %d, want %d", v, len(ms))
	}
	mustClose(t, s)
	// A second start finds nothing pending, also with migrations turned off.
	s, err = Open(path, key, Options{Version: "test", ManualMigration: true})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	mustClose(t, s)
	if got := backups(t, dir); len(got) != 0 {
		t.Errorf("backups without a pending migration: %v", got)
	}
}

func TestOpenRefuses(t *testing.T) {
	cases := []struct {
		name string
		// prepare changes the database after the schema was applied; nil leaves a new, empty file.
		prepare func(t *testing.T, s *Store)
		opts    Options
		want    error
		text    string
	}{
		{"no version", nil, Options{}, nil, "the version of mirror is empty"},
		{"pending", nil, Options{Version: "test", ManualMigration: true}, ErrMigrationPending,
			"mirror database migrate"},
		{"newer", func(t *testing.T, s *Store) {
			if _, err := s.db.writable.Exec("INSERT INTO schema_migrations VALUES ((SELECT max(version) + 1 FROM " +
				"schema_migrations), '" + strings.Repeat("0", 64) + "', 1, 'v9')"); err != nil {
				t.Fatal(err)
			}
		}, testOptions, ErrNewerDatabase, "start the mirror that wrote it"},
		{"damaged", func(t *testing.T, s *Store) {
			if _, err := s.db.writable.Exec("DROP TRIGGER hash_records_never_changed; DROP TRIGGER tokens_fixed"); err != nil {
				t.Fatal(err)
			}
		}, testOptions, ErrSchemaDamaged, "hash_records_never_changed, tokens_fixed are missing"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := tempDir(t)
			path := filepath.Join(dir, "mirror.db")
			key := writeKey(t, dir, "database.key")
			if c.prepare != nil {
				s := mustOpen(t, path, key)
				c.prepare(t, s)
				mustClose(t, s)
			}
			_, err := Open(path, key, c.opts)
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) || !strings.Contains(err.Error(), c.text) {
				t.Fatalf("Open: %v, want %v with %q", err, c.want, c.text)
			}
			if strings.Contains(err.Error(), dir) {
				t.Errorf("the error %q shows the folder", err)
			}
		})
	}
}

var (
	hexA = strings.Repeat("a", 64)
	hexB = strings.Repeat("b", 64)
	// Blob literals of 32 bytes, for the hash of a token secret and of a session id.
	blob1 = "x'" + strings.Repeat("11", 32) + "'"
	blob2 = "x'" + strings.Repeat("22", 32) + "'"
	blob3 = "x'" + strings.Repeat("33", 32) + "'"
)

// fixture has one valid row for each table, in an order that the foreign keys accept.
var fixture = []string{
	"INSERT INTO hash_records VALUES ('npm', 'left-pad', '1.3.0', 'left-pad-1.3.0.tgz', '" + hexA +
		"', 10, NULL, NULL, 1, 'upstream')",
	"INSERT INTO hash_records VALUES ('go', 'golang.org/x/text', 'v0.14.0', 'v0.14.0.zip', '" + hexB +
		"', 10, 'h1', 'ScX5w1R8F1d5QdvY4xwWm4/a+lQ8M0y7LTA7nGyDvZw=', 1, 'first-download')",
	"INSERT INTO publish_times VALUES ('npm', 'left-pad', '1.3.0', '', 1523235600000000, 2)",
	"INSERT INTO publish_times VALUES ('pypi', 'requests', '2.32.3', 'requests-2.32.3.tar.gz', 1, 2)",
	"INSERT INTO blobs VALUES ('" + hexA + "', 10, 'present', 1)",
	"INSERT INTO blob_uses VALUES ('npm-main', '" + hexA + "', 1, 1)",
	"INSERT INTO pins (mirror, type, package, version, pinned_by, pinned_at) VALUES ('npm-main', 'npm', 'left-pad', NULL, 'alice', 1)",
	"INSERT INTO quarantine_marks VALUES ('" + hexB + "', 'npm', 'evil', '1.0.0', 'MAL-2026-1', 1)",
	"INSERT INTO quarantine_files VALUES ('" + hexB + "', 'malware', NULL, 1)",
	"INSERT INTO quarantine_files VALUES ('" + strings.Repeat("c", 64) + "', 'blob-damaged', '" + hexA + "', 1)",
	"INSERT INTO settings VALUES ('policy.cooldown', '\"5d\"', 'slow team', 'platform', 'alice', 1, NULL)",
	"INSERT INTO deny_entries (level, scope, type, package, version, reason, created_by, created_at) " +
		"VALUES ('type', 'npm', 'npm', 'evil-*', NULL, 'typosquats', 'alice', 1)",
	"INSERT INTO allow_entries (level, scope, type, package, version, reason, created_by, created_at) " +
		"VALUES ('mirror', 'npm-main', 'npm', 'left-pad', '1.3.0', 'fix', 'alice', 1)",
	"INSERT INTO exemptions (mirror, type, package, version, owner, reason, expires_at, requested_by, approved_by, " +
		"approved_at) VALUES ('npm-main', 'npm', 'left-pad', '1.3.1', 'platform', 'fix', 100, 'bob', 'alice', 1)",
	"INSERT INTO exemption_requests (mirror, type, package, version, reason, requester_id, requested_by, " +
		"block_code, block_until, created_at, state) VALUES ('npm-main', 'npm', 'next', '16.5.2', 'release', 2, " +
		"'token:t3', 'cooldown-active', 50, 1, 'open')",
	"INSERT INTO malware_releases (mirror, type, package, version, owner, reason, expires_at, released_by, " +
		"released_at, reports) VALUES ('npm-main', 'npm', 'evil', '1.0.0', 'security', 'analysis', 100, 'alice', 1, " +
		"'[\"MAL-1\"]')",
	insertUser + "(1, 'alice', 'admin', 'local', x'01', NULL, NULL, 0, 1)",
	insertUser + "(2, 'bob', 'developer', 'oidc', NULL, 'https://idp.example', 'sub-bob', 0, 1)",
	insertUser + "(3, 'glass', 'admin', 'break-glass', x'01', NULL, NULL, 0, 1)",
	"INSERT INTO tokens (id, kind, name, owner_id, secret_sha256, created_by, created_at, expires_at, scopes_open) " +
		"VALUES ('t1', 'pull', 'laptop', 2, " + blob1 + ", 'bob', 1, 100, 1)",
	"INSERT INTO tokens (id, kind, name, owner_id, secret_sha256, created_by, created_at, expires_at, scopes_open) " +
		"VALUES ('t2', 'api', 'siem-export', NULL, " + blob2 + ", 'alice', 1, 100, 1)",
	"INSERT INTO token_scopes VALUES ('t1', 'pull'), ('t2', 'audit.read')",
	"UPDATE tokens SET scopes_open = NULL",
	"UPDATE tokens SET revoked_at = 5 WHERE id = 't1'",
	"INSERT INTO sessions VALUES (" + blob3 + ", 1, 'admin', 1, 100)",
	"INSERT INTO session_last_seen VALUES (" + blob3 + ", 5)",
}

// fixtureStore returns a database with the schema and the fixture, written in one transaction as the apply
// function writes a command.
func fixtureStore(t *testing.T) *Store {
	t.Helper()
	s := newStore(t)
	tx, err := s.db.writable.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range fixture {
		if _, err := tx.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSchemaConstraints runs statements that must fail on a database that holds the fixture. Each case is a bug
// that the schema stops on its own, whatever code writes the row.
func TestSchemaConstraints(t *testing.T) {
	s := fixtureStore(t)
	for _, c := range constraintCases() {
		t.Run(c.name, func(t *testing.T) {
			_, err := s.db.writable.Exec(c.stmt)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s: %v, want an error with %q", c.stmt, err, c.want)
			}
		})
	}
}

// TestLogoutDropsLastSeen deletes a session: its last request on this node goes with it.
func TestLogoutDropsLastSeen(t *testing.T) {
	s := fixtureStore(t)
	if _, err := s.db.writable.Exec("DELETE FROM sessions"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.writable.QueryRow("SELECT count(*) FROM session_last_seen").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d rows of session_last_seen after the logout, %v", n, err)
	}
}

func recordConstraintCases() []struct{ name, stmt, want string } {
	hr := "INSERT INTO hash_records VALUES ('npm', 'p', '1', 'f', "
	return []struct{ name, stmt, want string }{
		{"hash record of an unknown type", "INSERT INTO hash_records VALUES ('gem', 'p', '1', 'f', '" + hexA +
			"', 1, NULL, NULL, 1, 'upstream')", "CHECK"},
		{"hash in upper case", hr + "'" + strings.ToUpper(hexA) + "', 1, NULL, NULL, 1, 'upstream')", "CHECK"},
		{"short hash", hr + "'abc', 1, NULL, NULL, 1, 'upstream')", "CHECK"},
		{"negative size", hr + "'" + hexA + "', -1, NULL, NULL, 1, 'upstream')", "CHECK"},
		{"unknown source", hr + "'" + hexA + "', 1, NULL, NULL, 1, 'guess')", "CHECK"},
		{"empty package", "INSERT INTO hash_records VALUES ('npm', '', '1', 'f', '" + hexA +
			"', 1, NULL, NULL, 1, 'upstream')", "CHECK"},
		{"type hash without value", hr + "'" + hexA + "', 1, 'h1', NULL, 1, 'upstream')", "CHECK"},
		{"type hash without algorithm", hr + "'" + hexA + "', 1, NULL, 'x', 1, 'upstream')", "CHECK"},
		{"algorithm in upper case", hr + "'" + hexA + "', 1, 'H1', 'x', 1, 'upstream')", "CHECK"},
		{"time as text", hr + "'" + hexA + "', 1, NULL, NULL, 'yesterday', 'upstream')", "cannot store TEXT"},
		{"publish time without a time", "INSERT INTO publish_times VALUES ('npm', 'p', '1', '', NULL, 1)", "NOT NULL"},
		{"publish time of an unknown type", "INSERT INTO publish_times VALUES ('gem', 'p', '1', '', 1, 1)", "CHECK"},
		{"changed publish time", "UPDATE publish_times SET published_at = 0", "never changed"},
		{"deleted publish time", "DELETE FROM publish_times", "never deleted"},
		{"replaced publish time", "INSERT OR REPLACE INTO publish_times VALUES ('npm', 'left-pad', '1.3.0', '', 0, 3)",
			"never replaced"},
		{"changed deny entry", "UPDATE deny_entries SET reason = 'other'", "never changed"},
		{"changed allow entry", "UPDATE allow_entries SET version = '1.3.1'", "never changed"},
		{"replaced deny entry", "INSERT OR REPLACE INTO deny_entries (id, level, scope, type, package, reason, " +
			"created_by, created_at) SELECT id, 'type', 'go', 'go', 'x', 'r', 'bob', 2 FROM deny_entries",
			"never replaced"},
		{"replaced allow entry", "INSERT OR REPLACE INTO allow_entries (level, scope, type, package, version, reason, " +
			"created_by, created_at) VALUES ('mirror', 'npm-main', 'npm', 'left-pad', '1.3.0', 'other', 'bob', 2)",
			"never replaced"},
		{"long deny entry", "INSERT INTO deny_entries (level, scope, type, package, reason, created_by, created_at) " +
			"VALUES ('type', 'go', 'go', '" + strings.Repeat("p", 1025) + "', 'r', 'bob', 2)", "longer than"},
		{"long allow reason", "INSERT INTO allow_entries (level, scope, type, package, reason, created_by, " +
			"created_at) VALUES ('type', 'go', 'go', 'p', '" + strings.Repeat("r", 4097) + "', 'bob', 2)",
			"longer than"},
		{"long allow version", "INSERT INTO allow_entries (level, scope, type, package, version, reason, created_by, " +
			"created_at) VALUES ('type', 'go', 'go', 'p', '" + strings.Repeat("1", 257) + "', 'r', 'bob', 2)",
			"longer than"},
		{"count of entry changes goes back", "UPDATE policy_entry_changes SET n = 0", "only grows"},
		{"count of entry changes removed", "DELETE FROM policy_entry_changes", "never deleted"},
		{"second count of entry changes", "INSERT INTO policy_entry_changes VALUES (2, 9)", "one row"},
	}
}

// entryConstraintCases are the checks of the deny and allow entries.
func entryConstraintCases() []struct{ name, stmt, want string } {
	return []struct{ name, stmt, want string }{
		{"prefix with a version", "INSERT INTO deny_entries (level, scope, type, package, version, reason, " +
			"created_by, created_at) VALUES ('mirror', 'npm-main', 'npm', 'evil-*', '1.0.0', 'r', 'alice', 1)", "CHECK"},
		{"star inside a name", "INSERT INTO deny_entries (level, scope, type, package, reason, created_by, " +
			"created_at) VALUES ('mirror', 'npm-main', 'npm', 'ev*il', 'r', 'alice', 1)", "CHECK"},
		{"deny entry of an unknown type", "INSERT INTO deny_entries (level, scope, type, package, reason, " +
			"created_by, created_at) VALUES ('type', 'gem', 'gem', 'evil', 'r', 'alice', 1)", "CHECK"},
		{"mirror entry without a package type", "INSERT INTO deny_entries (level, scope, type, package, reason, " +
			"created_by, created_at) VALUES ('mirror', 'npm-main', '', 'evil', 'r', 'alice', 1)",
			"entry_has_package_type"},
		{"type entry of another package type", "INSERT INTO allow_entries (level, scope, type, package, reason, " +
			"created_by, created_at) VALUES ('type', 'npm', 'pypi', 'evil', 'r', 'alice', 1)", "CHECK"},
		{"second deny entry", "INSERT INTO deny_entries (level, scope, type, package, reason, created_by, " +
			"created_at) VALUES ('type', 'npm', 'npm', 'evil-*', 'again', 'bob', 2)", "never replaced"},
		{"deny entry without reason", "INSERT INTO deny_entries (level, scope, type, package, reason, created_by, " +
			"created_at) VALUES ('type', 'npm', 'npm', 'bad', '', 'alice', 1)", "CHECK"},
		{"allow entry for a prefix", "INSERT INTO allow_entries (level, scope, type, package, reason, created_by, " +
			"created_at) VALUES ('type', 'npm', 'npm', 'left-*', 'r', 'alice', 1)", "CHECK"},
	}
}

func constraintCases() []struct{ name, stmt, want string } {
	const rel = "INSERT INTO malware_releases (mirror, type, package, version, owner, reason, expires_at, " +
		"released_by, released_at, reports) VALUES "
	cases := append(append(recordConstraintCases(), entryConstraintCases()...), exemptionConstraintCases()...)
	return append(cases, []struct{ name, stmt, want string }{
		{"use of an unknown blob", "INSERT INTO blob_uses VALUES ('npm-main', '" + hexB + "', 1, 1)", "FOREIGN KEY"},
		{"blob in use", "DELETE FROM blobs", "FOREIGN KEY"},
		{"second pin of a package", "INSERT INTO pins (mirror, type, package, pinned_by, pinned_at) " +
			"VALUES ('npm-main', 'npm', 'left-pad', 'bob', 2)", "never replaced"},
		{"damaged file without its blob", "INSERT INTO quarantine_files VALUES ('" + hexA +
			"', 'blob-damaged', NULL, 1)", "CHECK"},
		{"release without owner", rel + "('npm-main', 'npm', 'x', '1', '', 'r', 100, 'alice', 1, '[\"M\"]')", "CHECK"},
		{"release without a package type", rel + "('npm-main', '', 'x', '1', 'o', 'r', 100, 'alice', 1, '[\"M\"]')",
			"malware_release_has_package_type"},
		{"second active release", rel + "('npm-main', 'npm', 'evil', '1.0.0', 'o', 'r', 200, 'bob', 2, '[\"M\"]')",
			"never made twice"},
		{"release that ends before it starts", rel + "('npm-main', 'npm', 'x', '1', 'o', 'r', 1, 'alice', 1, '[\"M\"]')",
			"CHECK"},
		{"release changed", "UPDATE malware_releases SET expires_at = 50", "never changed"},
		{"release without reports", rel + "('npm-main', 'npm', 'x', '1', 'o', 'r', 100, 'alice', 1, '[]')",
			"malware_release_names_reports"},
		{"release with reports that are no list", rel + "('npm-main', 'npm', 'x', '1', 'o', 'r', 100, 'alice', 1, " +
			"'{}')", "malware_release_names_reports"},
		{"release with long reports", rel + "('npm-main', 'npm', 'x', '1', 'o', 'r', 100, 'alice', 1, '[\"" +
			strings.Repeat("M", 16384) + "\"]')", "longer than the API allows"},
		{"long release", rel + "('npm-main', 'npm', 'x', '1', 'o', '" + strings.Repeat("r", 4097) + "', 100, " +
			"'alice', 1, '[\"M\"]')", "longer than the API allows"},
		{"name that differs in case", insertUser + "(4, 'Alice', 'reader', 'local', x'01', NULL, NULL, " +
			"0, 1)", "UNIQUE"},
		{"unknown role", insertUser + "(4, 'carol', 'root', 'local', x'01', NULL, NULL, 0, 1)", "CHECK"},
		{"local user without password", insertUser + "(4, 'carol', 'reader', 'local', NULL, NULL, " +
			"NULL, 0, 1)", "CHECK"},
		{"OIDC user with password", insertUser + "(4, 'carol', 'reader', 'oidc', x'01', 'https://i', " +
			"'s', 0, 1)", "CHECK"},
		{"second break-glass admin", insertUser + "(4, 'glass2', 'admin', 'break-glass', x'01', NULL, " +
			"NULL, 0, 1)", "UNIQUE"},
		{"break-glass reader", "UPDATE users SET role = 'reader' WHERE id = 3", "CHECK"},
		{"token secret of 31 bytes", "INSERT INTO tokens (id, kind, name, secret_sha256, created_by, created_at, " +
			"expires_at) VALUES ('t3', 'api', 'n', x'" + strings.Repeat("44", 31) + "', 'alice', 1, 100)", "CHECK"},
		{"token secret as text", "INSERT INTO tokens (id, kind, name, secret_sha256, created_by, created_at, " +
			"expires_at) VALUES ('t3', 'api', 'n', '" + strings.Repeat("4", 32) + "', 'alice', 1, 100)",
			"cannot store TEXT"},
		{"token that never expires", "INSERT INTO tokens (id, kind, name, secret_sha256, created_by, created_at, " +
			"expires_at) VALUES ('t3', 'api', 'n', x'" + strings.Repeat("44", 32) + "', 'alice', 1, 1)", "CHECK"},
		{"token of an unknown user", "INSERT INTO tokens (id, kind, name, owner_id, secret_sha256, created_by, " +
			"created_at, expires_at) VALUES ('t3', 'api', 'n', 9, x'" + strings.Repeat("44", 32) +
			"', 'alice', 1, 100)", "FOREIGN KEY"},
		{"token with a used secret", "INSERT INTO tokens (id, kind, name, secret_sha256, created_by, created_at, " +
			"expires_at) VALUES ('t3', 'api', 'n', " + blob1 + ", 'alice', 1, 100)", "never replaced"},
		{"replaced token", "INSERT OR REPLACE INTO tokens (id, kind, name, secret_sha256, created_by, created_at, " +
			"expires_at) VALUES ('t2', 'api', 'n', x'" + strings.Repeat("44", 32) + "', 'alice', 1, 9999)",
			"never replaced"},
		{"longer token", "UPDATE tokens SET expires_at = 9999 WHERE id = 't2'", "never change"},
		{"renamed token", "UPDATE tokens SET name = 'other' WHERE id = 't2'", "never change"},
		{"other creator", "UPDATE tokens SET created_by = 'bob' WHERE id = 't2'", "never change"},
		{"undone revocation", "UPDATE tokens SET revoked_at = NULL WHERE id = 't1'", "never undone"},
		{"moved revocation", "UPDATE tokens SET revoked_at = 50 WHERE id = 't1'", "never undone"},
		{"reopened scopes", "UPDATE tokens SET scopes_open = 1 WHERE id = 't2'", "never open again"},
		{"deleted token", "DELETE FROM tokens WHERE id = 't2'", "never deleted"},
		{"scope after creation", "INSERT INTO token_scopes VALUES ('t2', 'status.read')", "only when the token"},
		{"deleted scope", "DELETE FROM token_scopes", "never change"},
		{"filled open table", "INSERT INTO token_scopes_open VALUES (1)", "stays empty"},
		{"new secret for a token", "UPDATE tokens SET secret_sha256 = " + blob3 + " WHERE id = 't2'", "never change"},
		{"new owner for a token", "UPDATE tokens SET owner_id = 1 WHERE id = 't2'", "never change"},
		{"changed scope", "UPDATE token_scopes SET scope = 'status.read' WHERE token_id = 't2'", "never change"},
		{"session of another port", "INSERT INTO sessions VALUES (x'" + strings.Repeat("55", 32) + "', 1, " +
			"'repository', 1, 100)", "CHECK"},
		{"session id of 16 bytes", "INSERT INTO sessions VALUES (x'" + strings.Repeat("55", 16) + "', 1, 'user', " +
			"1, 100)", "CHECK"},
		{"session of an unknown user", "INSERT INTO sessions VALUES (x'" + strings.Repeat("55", 32) + "', 9, " +
			"'user', 1, 100)", "FOREIGN KEY"},
		{"longer session", "UPDATE sessions SET expires_at = 1000", "never changes"},
		{"replaced session", "INSERT OR REPLACE INTO sessions VALUES (" + blob3 + ", 2, 'user', 1, 100)",
			"never replaced"},
		{"setting changed by nobody", "INSERT INTO settings VALUES ('cache.mode', 'on', '', '', '', 1, NULL)", "CHECK"},
	}...)
}

// insertUser names the columns of migration 1, so a row of the tests stays valid when a migration adds a column.
const insertUser = "INSERT INTO users (id, name, role, kind, password_hash, oidc_issuer, oidc_subject, disabled, " +
	"created_at) VALUES "

// TestCacheUse reads the use of the cache of the fixture: one present blob of 10 bytes, used by npm-main, and a
// blob that is absent, which counts for nothing.
func TestCacheUse(t *testing.T) {
	s := fixtureStore(t)
	if _, err := s.db.writable.Exec("INSERT INTO blobs VALUES ('" + hexB + "', 99, 'absent', 1)"); err != nil {
		t.Fatal(err)
	}
	got, err := s.CacheUse(context.Background())
	want := CacheUse{Blobs: 1, Bytes: 10, Mirrors: map[string]MirrorCacheUse{"npm-main": {Blobs: 1, Bytes: 10}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("CacheUse = %+v, %v", got, err)
	}
	for n := range 2 {
		if _, err := s.CacheUse(newFaultCtx(n)); err == nil {
			t.Errorf("CacheUse with a context that ends at check %d: no error", n)
		}
	}
}
