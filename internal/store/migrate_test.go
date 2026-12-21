// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// testMigrations numbers sqls from 1, as loadMigrations would.
func testMigrations(sqls ...string) []migration {
	ms := make([]migration, len(sqls))
	for i, q := range sqls {
		sum := sha256.Sum256([]byte(q))
		ms[i] = migration{version: i + 1, name: "test " + string(rune('1'+i)), sql: q, sum: hex.EncodeToString(sum[:])}
	}
	return ms
}

// rawStore opens a database without a migration, so a test can run its own.
func rawStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := tempDir(t)
	s, err := open(filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dir
}

func schemaVersion(t *testing.T, s *Store) int {
	t.Helper()
	sums, err := s.appliedSums(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(sums)
}

func backups(t *testing.T, dir string) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(dir, "*.backup"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func tableExists(t *testing.T, s *Store, name string) bool {
	t.Helper()
	var n int
	if err := s.db.writable.QueryRow("SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?", name).
		Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

const (
	createA = "CREATE TABLE a (x INTEGER NOT NULL);"
	alterA  = "ALTER TABLE a ADD COLUMN y TEXT;"
	fillA   = "INSERT INTO a (x, y) VALUES (1, 'two');"
	failing = "CREATE TABLE b (v INTEGER); INSERT INTO missing VALUES (1);"
)

func TestEmbeddedMigrations(t *testing.T) {
	t.Parallel()
	ms, err := loadMigrations(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) == 0 || ms[0].name != "0001_first_schema.sql" {
		t.Fatalf("the embedded migrations start with %v", ms)
	}
}

func TestLoadMigrationsRefuses(t *testing.T) {
	t.Parallel()
	file := &fstest.MapFile{Data: []byte(createA)}
	cases := []struct {
		name  string
		files fstest.MapFS
		want  string
	}{
		{"gap", fstest.MapFS{"m/0001_a.sql": file, "m/0003_c.sql": file}, "number 3, want 2"},
		{"no first", fstest.MapFS{"m/0002_b.sql": file}, "number 2, want 1"},
		{"short number", fstest.MapFS{"m/001_a.sql": file}, "not NNNN_words.sql"},
		{"letters", fstest.MapFS{"m/abcd_a.sql": file}, "not NNNN_words.sql"},
		{"upper case", fstest.MapFS{"m/0001_A.sql": file}, "not NNNN_words.sql"},
		{"no words", fstest.MapFS{"m/0001_.sql": file}, "not NNNN_words.sql"},
		{"dash", fstest.MapFS{"m/0001-a.sql": file}, "not NNNN_words.sql"},
		{"other file", fstest.MapFS{"m/README.md": file}, "not NNNN_words.sql"},
		{"folder", fstest.MapFS{"m/0001_a.sql/x": file}, "not NNNN_words.sql"},
		{"no folder", fstest.MapFS{}, "read the migrations"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := loadMigrations(c.files, "m")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("loadMigrations: %v, want an error with %q", err, c.want)
			}
		})
	}
}

func TestMigrateInOrder(t *testing.T) {
	t.Parallel()
	s, dir := rawStore(t)
	ctx := context.Background()
	ms := testMigrations(createA, alterA, fillA)
	if err := s.migrate(ctx, ms, Options{Version: "v1.2.3"}); err != nil {
		t.Fatal(err)
	}
	var y string
	if err := s.db.writable.QueryRow("SELECT y FROM a WHERE x = 1").Scan(&y); err != nil || y != "two" {
		t.Fatalf("the migrations did not run in order: %q, %v", y, err)
	}
	rows, err := s.db.writable.Query("SELECT version, sha256, mirror_version FROM schema_migrations ORDER BY version")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for i := 0; rows.Next(); i++ {
		var v int
		var sum, version string
		if err := rows.Scan(&v, &sum, &version); err != nil {
			t.Fatal(err)
		}
		if v != i+1 || sum != ms[i].sum || version != "v1.2.3" {
			t.Errorf("row %d: version %d, sum %s, mirror %s", i, v, sum, version)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// A second run finds nothing pending, so it writes no backup.
	if err := s.migrate(ctx, ms, Options{Version: "v1.2.3"}); err != nil {
		t.Fatal(err)
	}
	if got := backups(t, dir); len(got) != 0 {
		t.Errorf("backups without a pending migration: %v", got)
	}
}

func TestFailedMigrationRollsBack(t *testing.T) {
	t.Parallel()
	s, _ := rawStore(t)
	ctx := context.Background()
	if err := s.migrate(ctx, testMigrations(createA), testOptions); err != nil {
		t.Fatal(err)
	}
	err := s.migrate(ctx, testMigrations(createA, failing), testOptions)
	if err == nil || !strings.Contains(err.Error(), "stays at schema version 1") {
		t.Fatalf("migrate: %v, want a failure that keeps version 1", err)
	}
	if v := schemaVersion(t, s); v != 1 {
		t.Errorf("schema version %d after a failed migration, want 1", v)
	}
	if tableExists(t, s, "b") {
		t.Error("the failed migration left its table b")
	}
}

func TestFailedFirstMigrationLeavesNothing(t *testing.T) {
	t.Parallel()
	s, _ := rawStore(t)
	if err := s.migrate(context.Background(), testMigrations(failing), testOptions); err == nil {
		t.Fatal("a failing first migration passed")
	}
	if tableExists(t, s, "schema_migrations") || tableExists(t, s, "b") {
		t.Error("a failed first migration left a table")
	}
}

func TestMigrationWithBrokenReference(t *testing.T) {
	t.Parallel()
	s, _ := rawStore(t)
	broken := "PRAGMA defer_foreign_keys = ON; CREATE TABLE p (id INTEGER PRIMARY KEY); " +
		"CREATE TABLE c (pid INTEGER REFERENCES p (id)); INSERT INTO c VALUES (5);"
	err := s.migrate(context.Background(), testMigrations(broken), testOptions)
	if err == nil || !strings.Contains(err.Error(), "table c refers to a missing row of table p") {
		t.Fatalf("migrate: %v, want the broken reference", err)
	}
	if tableExists(t, s, "c") {
		t.Error("the migration with a broken reference was kept")
	}
}

func TestRefusedDatabases(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		applied []string
		known   []string
		opts    Options
		want    error
		text    string
	}{
		{"changed", []string{createA}, []string{createA + " "}, testOptions, ErrMigrationChanged, "test 1 differs"},
		{"newer", []string{createA, alterA}, []string{createA}, testOptions, ErrNewerDatabase,
			"schema version 2, and this mirror knows versions up to 1"},
		{"pending", []string{createA}, []string{createA, alterA}, Options{Version: "test", ManualMigration: true},
			ErrMigrationPending, "run mirror database migrate"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, dir := rawStore(t)
			ctx := context.Background()
			if err := s.migrate(ctx, testMigrations(c.applied...), testOptions); err != nil {
				t.Fatal(err)
			}
			err := s.migrate(ctx, testMigrations(c.known...), c.opts)
			if !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.text) {
				t.Fatalf("migrate: %v, want %v with %q", err, c.want, c.text)
			}
			if v := schemaVersion(t, s); v != len(c.applied) {
				t.Errorf("schema version %d, want %d", v, len(c.applied))
			}
			if got := backups(t, dir); len(got) != 0 {
				t.Errorf("a refused database got a backup: %v", got)
			}
		})
	}
}

func TestAppliedMigrationsWithAGap(t *testing.T) {
	t.Parallel()
	s, _ := rawStore(t)
	if err := s.migrate(context.Background(), testMigrations(createA, alterA), testOptions); err != nil {
		t.Fatal(err)
	}
	// Only a hand-made change can make a gap: the triggers stop every delete.
	if _, err := s.db.writable.Exec("DELETE FROM schema_migrations WHERE version = 1"); err == nil {
		t.Fatal("an applied migration was deleted")
	}
	if _, err := s.db.writable.Exec("DROP TRIGGER schema_migrations_never_deleted; " +
		"DELETE FROM schema_migrations WHERE version = 1"); err != nil {
		t.Fatal(err)
	}
	err := s.migrate(context.Background(), testMigrations(createA, alterA), testOptions)
	if err == nil || !strings.Contains(err.Error(), "gap before number 2") {
		t.Fatalf("migrate: %v, want the gap", err)
	}
}

func TestSchemaVersionOnlyMovesForward(t *testing.T) {
	t.Parallel()
	s, _ := rawStore(t)
	if err := s.migrate(context.Background(), testMigrations(createA), testOptions); err != nil {
		t.Fatal(err)
	}
	sum := strings.Repeat("0", 64)
	for _, q := range []string{
		"UPDATE schema_migrations SET sha256 = '" + sum + "'",
		"UPDATE schema_migrations SET version = 2",
		"DELETE FROM schema_migrations",
		"INSERT INTO schema_migrations VALUES (3, '" + sum + "', 1, 'x')",
		"INSERT INTO schema_migrations VALUES (1, '" + sum + "', 1, 'x')",
	} {
		if _, err := s.db.writable.Exec(q); err == nil {
			t.Errorf("%s: passed", q)
		}
	}
	if v := schemaVersion(t, s); v != 1 {
		t.Errorf("schema version %d, want 1", v)
	}
}

func TestBackupBeforeMigration(t *testing.T) {
	t.Parallel()
	s, dir := rawStore(t)
	ctx := context.Background()
	if err := s.migrate(ctx, testMigrations("CREATE TABLE secret (v TEXT);"), testOptions); err != nil {
		t.Fatal(err)
	}
	if got := backups(t, dir); len(got) != 0 {
		t.Fatalf("a new database got a backup: %v", got)
	}
	if _, err := s.db.writable.Exec("INSERT INTO secret (v) VALUES (?)", marker); err != nil {
		t.Fatal(err)
	}
	ms := testMigrations("CREATE TABLE secret (v TEXT);", "DROP TABLE secret;")
	if err := s.migrate(ctx, ms, testOptions); err != nil {
		t.Fatal(err)
	}
	found := backups(t, dir)
	if len(found) != 1 || !strings.HasPrefix(filepath.Base(found[0]), "mirror.db.schema-1.") {
		t.Fatalf("backups %v, want one of schema version 1", found)
	}
	checkBackup(t, found[0], filepath.Join(dir, "database.key"))
}

// checkBackup checks that the backup at path has mode 0600, is encrypted, opens with the key of the database, and
// holds the state before the migration.
func checkBackup(t *testing.T, path, keyFile string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := fileperm.Check(f); err != nil {
		t.Errorf("the backup is not private: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(marker)) || bytes.Contains(raw, []byte("SQLite format 3")) {
		t.Error("the backup is not encrypted")
	}
	b, err := open(path, keyFile)
	if err != nil {
		t.Fatalf("open the backup: %v", err)
	}
	defer mustClose(t, b)
	if v := schemaVersion(t, b); v != 1 {
		t.Errorf("the backup has schema version %d, want 1", v)
	}
	var got string
	if err := b.db.writable.QueryRow("SELECT v FROM secret").Scan(&got); err != nil || got != marker {
		t.Errorf("the backup holds %q, %v", got, err)
	}
}

func TestFailedBackupStopsMigration(t *testing.T) {
	t.Parallel()
	s, dir := rawStore(t)
	ctx := context.Background()
	if err := s.migrate(ctx, testMigrations(createA), testOptions); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("Windows and root write into a folder without write rights")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	err := s.migrate(ctx, testMigrations(createA, alterA), testOptions)
	if err == nil || !strings.Contains(err.Error(), "no migration ran") || strings.Contains(err.Error(), dir) {
		t.Fatalf("migrate: %v, want a failed backup without the folder", err)
	}
	if v := schemaVersion(t, s); v != 1 {
		t.Errorf("schema version %d after a failed backup, want 1", v)
	}
}

func TestFailedBackupLeavesNoFile(t *testing.T) {
	t.Parallel()
	s, dir := rawStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.backup(ctx, 1); err == nil || !strings.Contains(err.Error(), "no migration ran") {
		t.Fatalf("backup: %v, want a failure", err)
	}
	if got := backups(t, dir); len(got) != 0 {
		t.Errorf("a failed backup left %v", got)
	}
}

func TestPruneBackups(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	path := filepath.Join(dir, "mirror.db")
	day := func(d int) time.Time { return time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC) }
	write := func(version int, at time.Time) string {
		name := backupPath(path, version, at)
		if err := os.WriteFile(name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return filepath.Base(name)
	}
	// The clock was set back: older schema versions carry later times. The schema version orders first.
	v1, v2, v3a, v3b := write(1, day(9)), write(2, day(8)), write(3, day(5)), write(3, day(6))
	// The backup just written has the oldest time of all and stays.
	fresh := write(4, day(1))
	others := []string{"mirror.db", "mirror.db.schema-1.backup", "mirror.db.schema-x.20261201T000000.000000000Z.backup",
		"mirror.db.schema-1.yesterday.backup", "mirror.db.schema-99999999999999999999.20261201T000000.000000000Z.backup",
		"other.db.schema-1.20261201T000000.000000000Z.backup", "notes.txt"}
	for _, n := range others {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := pruneBackups(path, filepath.Join(dir, fresh), 3); err != nil {
		t.Fatal(err)
	}
	want := append([]string{v3a, v3b, fresh}, others...)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("left %v, want %v; %s and %s go", got, want, v1, v2)
	}
	if err := pruneBackups(filepath.Join(dir, "missing", "mirror.db"), fresh, 3); err == nil {
		t.Error("pruneBackups in a missing folder passed")
	}
}

// TestFailedMigrationKeepsBackups checks that old backups are removed only after the migrations succeeded.
func TestFailedMigrationKeepsBackups(t *testing.T) {
	t.Parallel()
	s, dir := rawStore(t)
	ctx := context.Background()
	if err := s.migrate(ctx, testMigrations(createA), testOptions); err != nil {
		t.Fatal(err)
	}
	for d := 1; d <= keepBackups; d++ {
		if err := os.WriteFile(backupPath(s.path, 1, time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC)), nil,
			0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrate(ctx, testMigrations(createA, failing), testOptions); err == nil {
		t.Fatal("a failing migration passed")
	}
	if got := backups(t, dir); len(got) != keepBackups+1 {
		t.Errorf("%d backups after a failed migration, want %d", len(got), keepBackups+1)
	}
}

func TestBackupsKeepTheNewestThree(t *testing.T) {
	t.Parallel()
	s, dir := rawStore(t)
	ctx := context.Background()
	sqls := []string{createA}
	if err := s.migrate(ctx, testMigrations(sqls...), testOptions); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		sqls = append(sqls, "CREATE TABLE t"+string(rune('0'+i))+" (v INTEGER);")
		if err := s.migrate(ctx, testMigrations(sqls...), testOptions); err != nil {
			t.Fatal(err)
		}
	}
	found := backups(t, dir)
	if len(found) != keepBackups {
		t.Fatalf("backups %v, want %d", found, keepBackups)
	}
	for _, f := range found {
		if strings.Contains(f, ".schema-1.") || strings.Contains(f, ".schema-2.") {
			t.Errorf("an old backup stayed: %s", filepath.Base(f))
		}
	}
}
