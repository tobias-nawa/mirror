// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"
)

// No migration deletes or rewrites an entry of the audit log (decision 0030).

// The errors of the migration runner. Open wraps them with the database file and the versions.
var (
	// ErrNewerDatabase means the database has a migration that this mirror does not know: a newer mirror wrote it.
	ErrNewerDatabase = errors.New("the database is newer than this mirror")
	// ErrMigrationChanged means an applied migration differs from the file of the same number in the binary.
	ErrMigrationChanged = errors.New("an applied migration was changed")
	// ErrMigrationPending means migrations are pending and Options.ManualMigration is set.
	ErrMigrationPending = errors.New("migrations are pending")
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// migration is one numbered SQL file. Its sum is the SHA-256 of the file and is stored when it is applied, so that
// a changed file is found (decision 0030).
type migration struct {
	version int
	name    string
	sql     string
	sum     string
}

// parseMigrationName returns the number of a migration file. The name has four digits, an underscore, and
// lower-case words, such as 0001_first_schema.sql.
func parseMigrationName(name string) (int, bool) {
	stem, ok := strings.CutSuffix(name, ".sql")
	if !ok || len(stem) < 6 || stem[4] != '_' {
		return 0, false
	}
	for _, r := range stem[5:] {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return 0, false
		}
	}
	for _, r := range stem[:4] {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	v, err := strconv.Atoi(stem[:4])
	return v, err == nil
}

// SchemaVersion returns the newest schema version that this program knows: the number of its last migration file.
// mirror update compares it with the schema of a release (docs/concepts/15-updates.md).
func SchemaVersion() (int, error) {
	ms, err := loadMigrations(migrationFiles, "migrations")
	return len(ms), err
}

// loadMigrations reads every file of dir in fsys. The numbers must run from 1 without a gap, and every file must
// have the form of parseMigrationName.
func loadMigrations(fsys fs.FS, dir string) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("read the migrations: %w", err)
	}
	var ms []migration
	for i, e := range entries {
		v, ok := parseMigrationName(e.Name())
		if !ok || e.IsDir() {
			return nil, fmt.Errorf("migration file %s: the name is not NNNN_words.sql", e.Name())
		}
		// ReadDir sorts by name, so the numbers must be 1, 2, 3, and so on.
		if v != i+1 {
			return nil, fmt.Errorf("migration file %s: number %d, want %d; the numbers run from 1 without a gap",
				e.Name(), v, i+1)
		}
		b, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("read migration file %s: %w", e.Name(), err)
		}
		sum := sha256.Sum256(b)
		ms = append(ms, migration{version: v, name: e.Name(), sql: string(b), sum: hex.EncodeToString(sum[:])})
	}
	return ms, nil
}

// migrationsTable records each applied migration. It is the one part of the schema that no migration file creates,
// because the runner reads it before the first migration. Like a migration file it never changes. The triggers let
// the version only move forward, one step at a time, and keep every row as it was written.
const migrationsTable = `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version        INTEGER PRIMARY KEY CHECK (version > 0),
    sha256         TEXT    NOT NULL CHECK (length(sha256) = 64 AND NOT sha256 GLOB '*[^0-9a-f]*'),
    applied_at     INTEGER NOT NULL,
    mirror_version TEXT    NOT NULL CHECK (mirror_version <> '')
) STRICT;
CREATE TRIGGER IF NOT EXISTS schema_migrations_forward BEFORE INSERT ON schema_migrations
WHEN NEW.version <> (SELECT ifnull(max(version), 0) + 1 FROM schema_migrations)
BEGIN
    SELECT RAISE(ABORT, 'the schema version moves forward one step at a time');
END;
CREATE TRIGGER IF NOT EXISTS schema_migrations_never_changed BEFORE UPDATE ON schema_migrations
BEGIN
    SELECT RAISE(ABORT, 'an applied migration is never changed');
END;
CREATE TRIGGER IF NOT EXISTS schema_migrations_never_deleted BEFORE DELETE ON schema_migrations
BEGIN
    SELECT RAISE(ABORT, 'an applied migration is never deleted');
END;`

// appliedSums returns the stored sum of each applied migration, in order: index 0 is migration 1.
func (s *Store) appliedSums(ctx context.Context) ([]string, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		"SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'schema_migrations'").Scan(&n)
	if err != nil || n == 0 {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, "SELECT version, sha256 FROM schema_migrations ORDER BY version")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sums []string
	for rows.Next() {
		var v int
		var sum string
		if err := rows.Scan(&v, &sum); err != nil {
			return nil, err
		}
		if v != len(sums)+1 {
			return nil, fmt.Errorf("the applied migrations have a gap before number %d", v)
		}
		sums = append(sums, sum)
	}
	return sums, rows.Err()
}

// migrate brings the database to the last of ms. It refuses a database that is newer than ms or whose applied
// migrations differ from ms, writes a backup before the first pending migration of a database that has a schema,
// and applies each pending migration in its own transaction.
func (s *Store) migrate(ctx context.Context, ms []migration, opts Options) error {
	applied, err := s.appliedSums(ctx)
	if err != nil {
		return fmt.Errorf("database file %s: read the applied migrations: %w", s.name, err)
	}
	if len(applied) > len(ms) {
		return fmt.Errorf("database file %s has schema version %d, and this mirror knows versions up to %d: %w; "+
			"start the mirror that wrote it, or restore a backup", s.name, len(applied), len(ms), ErrNewerDatabase)
	}
	for i, sum := range applied {
		if sum != ms[i].sum {
			return fmt.Errorf("database file %s: migration %s differs from the one that was applied: %w; "+
				"a released migration never changes, so start the mirror that applied it",
				s.name, ms[i].name, ErrMigrationChanged)
		}
	}
	pending := ms[len(applied):]
	if len(pending) == 0 {
		return nil
	}
	if opts.ManualMigration {
		return fmt.Errorf("database file %s has schema version %d and %d pending migrations: %w; "+
			"migrate_at_start is false, so run mirror database migrate", s.name, len(applied), len(pending),
			ErrMigrationPending)
	}
	// A database without a schema holds no data, so there is nothing to back up.
	var fresh string
	if len(applied) > 0 {
		if fresh, err = s.backup(ctx, len(applied)); err != nil {
			return err
		}
	}
	for _, m := range pending {
		if err := s.apply(ctx, m, opts.Version); err != nil {
			return fmt.Errorf("database file %s: apply migration %s: %w; the database stays at schema version %d",
				s.name, m.name, err, m.version-1)
		}
	}
	if fresh == "" {
		return nil
	}
	if err := pruneBackups(s.path, fresh, keepBackups); err != nil {
		return fmt.Errorf("database file %s: the migrations are applied, and old backups could not be removed: %w; "+
			"remove them by hand", s.name, err)
	}
	return nil
}

// apply runs one migration and records it in one transaction, so a failure leaves the database as it was.
func (s *Store) apply(ctx context.Context, m migration, mirrorVersion string) error {
	return s.inTx(ctx, "the migration", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, migrationsTable); err != nil {
			return fmt.Errorf("create the table of migrations: %w", err)
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO schema_migrations (version, sha256, applied_at, mirror_version) VALUES (?, ?, ?, ?)",
			m.version, m.sum, time.Now().UnixMicro(), mirrorVersion); err != nil {
			return fmt.Errorf("record the migration: %w", err)
		}
		return foreignKeyCheck(ctx, tx)
	})
}

// foreignKeyCheck fails when a row refers to a row that does not exist. SQLite checks foreign keys on each
// statement, but a migration that rebuilds a table can leave a reference behind
// (https://www.sqlite.org/lang_altertable.html#otheralter).
func foreignKeyCheck(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		var table string
		var rowid sql.NullInt64
		var parent string
		var fkid int
		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return err
		}
		return fmt.Errorf("table %s refers to a missing row of table %s", table, parent)
	}
	return rows.Err()
}
