// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"modernc.org/sqlite/vfs/xts"
)

const marker = "plain text that must not reach the disk"

// testOptions are the options of Open in the tests: the migrations run at start.
var testOptions = Options{Version: "test"}

// writeKey writes a new random key file with mode 0600 and returns its path.
func writeKey(t *testing.T, dir, name string) string {
	t.Helper()
	key := make([]byte, xts.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, key, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// skipOnWindows skips a test that needs Open to accept a key file: on Windows, Open refuses every key file until
// issue #121.
func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Open refuses every key file on Windows until issue #121")
	}
}

func mustOpen(t *testing.T, path, keyFile string) *Store {
	t.Helper()
	skipOnWindows(t)
	s, err := Open(path, keyFile, testOptions)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

func mustClose(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestCreateAndReopen(t *testing.T) {
	dir := t.TempDir()
	key := writeKey(t, dir, "database.key")
	path := filepath.Join(dir, "mirror.db")

	s := mustOpen(t, path, key)
	if _, err := s.db.Exec("CREATE TABLE t (v TEXT NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("INSERT INTO t (v) VALUES (?)", marker); err != nil {
		t.Fatal(err)
	}
	mustClose(t, s)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(marker)) {
		t.Error("the database file contains the plain text")
	}
	if bytes.Contains(raw, []byte("SQLite format 3")) {
		t.Error("the database file has a plain SQLite header")
	}

	s = mustOpen(t, path, key)
	defer mustClose(t, s)
	var got string
	if err := s.db.QueryRow("SELECT v FROM t").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != marker {
		t.Errorf("read %q, want %q", got, marker)
	}
}

func TestSettings(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	for _, c := range []struct{ pragma, want string }{
		{"journal_mode", "delete"},
		{"foreign_keys", "1"},
		{"busy_timeout", "5000"},
		{"application_id", "1835627122"},
	} {
		var got string
		if err := s.db.QueryRow("PRAGMA " + c.pragma).Scan(&got); err != nil {
			t.Fatalf("%s: %v", c.pragma, err)
		}
		if got != c.want {
			t.Errorf("%s is %q, want %q", c.pragma, got, c.want)
		}
	}
	if _, err := s.db.Exec("PRAGMA journal_mode=WAL"); err == nil {
		t.Error("the write-ahead log was accepted")
	}
}

func TestWrongKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mirror.db")
	s := mustOpen(t, path, writeKey(t, dir, "database.key"))
	if _, err := s.db.Exec("CREATE TABLE t (v TEXT)"); err != nil {
		t.Fatal(err)
	}
	mustClose(t, s)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	_, err = Open(path, writeKey(t, dir, "other.key"), testOptions)
	if !errors.Is(err, ErrWrongKey) {
		t.Fatalf("Open with another key: %v, want ErrWrongKey", err)
	}
	if !strings.Contains(err.Error(), "mirror.db") || strings.Contains(err.Error(), dir) {
		t.Errorf("the error %q must name the file and not its folder", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("Open with another key changed the database file")
	}
	if _, err := os.Stat(path + "-journal"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a journal is left next to the database: %v", err)
	}
}

func TestForeignDatabase(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	keyFile := writeKey(t, dir, "database.key")
	path := filepath.Join(dir, "other.db")
	key, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	name, vfs, err := xts.Register("", key)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+"?vfs="+name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE t (v TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(db.Close(), vfs.Close()); err != nil {
		t.Fatal(err)
	}
	// The driver creates the file with the mode of the umask, which Open would refuse first.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = Open(path, keyFile, testOptions)
	if err == nil || !strings.Contains(err.Error(), "not a mirror database") {
		t.Fatalf("Open of a database without mirror's application id: %v", err)
	}
}

func TestRefusedKeyFile(t *testing.T) {
	dir := t.TempDir()
	short := filepath.Join(dir, "short.key")
	long := filepath.Join(dir, "long.key")
	for path, size := range map[string]int{short: xts.KeySize - 1, long: xts.KeySize + 1} {
		if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(writeKey(t, dir, "target.key"), link); err != nil {
		t.Logf("no symbolic link on this system: %v", err)
		link = ""
	}
	cases := []struct {
		name, keyFile, want string
		// afterRights is true for a check that runs after the check of the rights, which refuses every file on
		// Windows.
		afterRights bool
	}{
		{"missing", filepath.Join(dir, "missing.key"), "key file missing.key: ", false},
		{"short", short, "has 31 bytes", true},
		{"long", long, "has 33 bytes", true},
		{"folder", dir, "not a regular file", false},
		{"link", link, "symbolic link", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.keyFile == "" {
				t.Skip("no symbolic link")
			}
			if c.afterRights {
				skipOnWindows(t)
			}
			db := filepath.Join(t.TempDir(), "mirror.db")
			_, err := Open(db, c.keyFile, testOptions)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Open: %v, want an error with %q", err, c.want)
			}
			if strings.Contains(err.Error(), dir) {
				t.Errorf("the error %q shows the folder", err)
			}
			if _, err := os.Stat(db); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a database file was created: %v", err)
			}
		})
	}
}

func TestPathWithQuestionMark(t *testing.T) {
	dir := t.TempDir()
	_, err := Open(filepath.Join(dir, "a?vfs=unix"), writeKey(t, dir, "database.key"), testOptions)
	if err == nil || !strings.Contains(err.Error(), "'?'") {
		t.Fatalf("Open: %v, want a refusal of '?'", err)
	}
}

func TestCreateFileError(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	key := writeKey(t, dir, "database.key")
	_, err := Open(filepath.Join(dir, "missing", "mirror.db"), key, testOptions)
	if !errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), dir) {
		t.Fatalf("Open in a missing folder: %v", err)
	}
}

// TestParallelWrites writes from several goroutines through the pool of database/sql; the busy timeout lets each
// writer wait for the lock of the others.
func TestParallelWrites(t *testing.T) {
	dir := t.TempDir()
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	if _, err := s.db.Exec("CREATE TABLE t (w INTEGER, i INTEGER)"); err != nil {
		t.Fatal(err)
	}
	const writers, rows = 8, 25
	var wg sync.WaitGroup
	errs := make(chan error, writers*rows)
	for w := range writers {
		wg.Go(func() {
			for i := range rows {
				if _, err := s.db.Exec("INSERT INTO t (w, i) VALUES (?, ?)", w, i); err != nil {
					errs <- err
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM t").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != writers*rows {
		t.Errorf("%d rows, want %d", n, writers*rows)
	}
}
