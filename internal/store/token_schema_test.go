// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"database/sql"
	"strings"
	"testing"
)

// createToken inserts a token with open scopes in tx, as the transaction that creates a token does.
func createToken(t *testing.T, tx *sql.Tx, id, kind, owner, secret string) {
	t.Helper()
	_, err := tx.Exec("INSERT INTO tokens (id, kind, name, owner_id, secret_sha256, created_by, created_at, "+
		"expires_at, scopes_open) VALUES (?, ?, 'n', "+owner+", "+secret+", 'alice', 1, 100, 1)", id, kind)
	if err != nil {
		t.Fatal(err)
	}
}

// TestTokenScopesFit writes scopes in the transaction that creates the tokens: a scope that does not fit the kind
// and the owner is refused there too.
func TestTokenScopesFit(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	if _, err := s.db.writable.Exec(insertUser + "(1, 'alice', 'admin', 'local', x'01', NULL, NULL, 0, 1)"); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.writable.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	createToken(t, tx, "pull", "pull", "1", blob1)
	createToken(t, tx, "machine", "api", "NULL", blob2)
	createToken(t, tx, "personal", "api", "1", blob3)
	for _, c := range []struct{ name, stmt, want string }{
		{"API scope on a pull token", "INSERT INTO token_scopes VALUES ('pull', 'audit.read')", "does not fit"},
		{"pull scope on an API token", "INSERT INTO token_scopes VALUES ('machine', 'pull')", "does not fit"},
		{"machine token approves", "INSERT INTO token_scopes VALUES ('machine', 'exemptions.approve')", "does not fit"},
		{"machine token releases", "INSERT INTO token_scopes VALUES ('machine', 'packages.release')", "does not fit"},
		{"token creates users", "INSERT INTO token_scopes VALUES ('personal', 'users.write')", "CHECK"},
		{"personal token acknowledges alerts", "INSERT INTO token_scopes VALUES ('personal', 'alerts.write')",
			"no token holds alerts.write"},
		{"machine token acknowledges alerts", "INSERT INTO token_scopes VALUES ('machine', 'alerts.write')",
			"no token holds alerts.write"},
		{"scope of an unknown token", "INSERT INTO token_scopes VALUES ('t9', 'pull')", "token"},
	} {
		if _, err := tx.Exec(c.stmt); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
	for _, q := range []string{
		"INSERT INTO token_scopes VALUES ('pull', 'pull')",
		"INSERT INTO token_scopes VALUES ('machine', 'audit.read')",
		"INSERT INTO token_scopes VALUES ('personal', 'exemptions.approve')",
		"UPDATE tokens SET scopes_open = NULL",
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.writable.QueryRow("SELECT count(*) FROM token_scopes").Scan(&n); err != nil || n != 3 {
		t.Errorf("%d scopes, %v; want 3", n, err)
	}
}

// TestTokenScopesCloseBeforeCommit checks that a transaction cannot commit a token whose scopes are still open, so
// no later transaction can add a scope.
func TestTokenScopesCloseBeforeCommit(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	tx, err := s.db.writable.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	createToken(t, tx, "machine", "api", "NULL", blob2)
	if err := tx.Commit(); err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
		t.Fatalf("commit of a token with open scopes: %v", err)
	}
	var n int
	if err := s.db.writable.QueryRow("SELECT count(*) FROM tokens").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d tokens after the refused commit, %v", n, err)
	}
	// Outside a transaction, the statement is its own transaction and fails the same way.
	_, err = s.db.writable.Exec("INSERT INTO tokens (id, kind, name, secret_sha256, created_by, created_at, expires_at, " +
		"scopes_open) VALUES ('m', 'api', 'n', " + blob2 + ", 'alice', 1, 100, 1)")
	if err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
		t.Errorf("a token with open scopes on its own: %v", err)
	}
}
