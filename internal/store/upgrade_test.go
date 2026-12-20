// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"path/filepath"
	"slices"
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
