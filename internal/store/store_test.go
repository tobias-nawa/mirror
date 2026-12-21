// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/fileperm"
	"modernc.org/sqlite/vfs/xts"
)

const marker = "plain text that must not reach the disk"

// testOptions are the options of Open in the tests: the migrations run at start.
var testOptions = Options{Version: "test"}

// tempDir returns a new folder that only the user who runs the test can open, as Open requires of the folder of the
// database. The folder of t.TempDir has the mode that the umask leaves, often 0755.
func tempDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := fileperm.Mkdir(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

// writeKey writes a new random key file and returns its path.
func writeKey(t *testing.T, dir, name string) string {
	t.Helper()
	key := make([]byte, xts.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	writePrivate(t, path, key)
	return path
}

// writePrivate writes a new file that only the user who runs the test can read: mode 0600, and on Windows an access
// list for that user, SYSTEM, and Administrators, whatever the temp folder gives.
func writePrivate(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := fileperm.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func mustOpen(t *testing.T, path, keyFile string) *Store {
	t.Helper()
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
	t.Parallel()
	dir := tempDir(t)
	key := writeKey(t, dir, "database.key")
	path := filepath.Join(dir, "mirror.db")

	s := mustOpen(t, path, key)
	if _, err := s.db.writable.Exec("CREATE TABLE t (v TEXT NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.writable.Exec("INSERT INTO t (v) VALUES (?)", marker); err != nil {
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
	if err := s.db.writable.QueryRow("SELECT v FROM t").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != marker {
		t.Errorf("read %q, want %q", got, marker)
	}
}

func TestSettings(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	defer mustClose(t, s)
	for _, c := range []struct{ pragma, want string }{
		{"journal_mode", "delete"},
		{"foreign_keys", "1"},
		{"busy_timeout", "5000"},
		{"application_id", "1835627122"},
	} {
		var got string
		if err := s.db.writable.QueryRow("PRAGMA " + c.pragma).Scan(&got); err != nil {
			t.Fatalf("%s: %v", c.pragma, err)
		}
		if got != c.want {
			t.Errorf("%s is %q, want %q", c.pragma, got, c.want)
		}
	}
	if _, err := s.db.writable.Exec("PRAGMA journal_mode=WAL"); err == nil {
		t.Error("the write-ahead log was accepted")
	}
}

func TestWrongKey(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	path := filepath.Join(dir, "mirror.db")
	s := mustOpen(t, path, writeKey(t, dir, "database.key"))
	if _, err := s.db.writable.Exec("CREATE TABLE t (v TEXT)"); err != nil {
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
	t.Parallel()
	dir := tempDir(t)
	keyFile := writeKey(t, dir, "database.key")
	path := filepath.Join(dir, "other.db")
	key, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	name, vfs, err := registerVFS(key)
	if err != nil {
		t.Fatal(err)
	}
	// The driver would create the file with the mode of the umask or the access list of the folder, which Open would
	// refuse first, so the file exists before the driver writes it.
	writePrivate(t, path, nil)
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

	_, err = Open(path, keyFile, testOptions)
	if err == nil || !strings.Contains(err.Error(), "not a mirror database") {
		t.Fatalf("Open of a database without mirror's application id: %v", err)
	}
}

func TestRefusedKeyFile(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	short := filepath.Join(dir, "short.key")
	long := filepath.Join(dir, "long.key")
	for path, size := range map[string]int{short: xts.KeySize - 1, long: xts.KeySize + 1} {
		writePrivate(t, path, make([]byte, size))
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(writeKey(t, dir, "target.key"), link); err != nil {
		t.Logf("no symbolic link on this system: %v", err)
		link = ""
	}
	cases := []struct {
		name, keyFile, want string
	}{
		{"missing", filepath.Join(dir, "missing.key"), "key file missing.key: "},
		{"short", short, "has 31 bytes"},
		{"long", long, "has 33 bytes"},
		{"folder", dir, "not a regular file"},
		{"link", link, "symbolic link"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.keyFile == "" {
				t.Skip("no symbolic link")
			}
			db := filepath.Join(tempDir(t), "mirror.db")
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
	t.Parallel()
	dir := tempDir(t)
	_, err := Open(filepath.Join(dir, "a?vfs=unix"), writeKey(t, dir, "database.key"), testOptions)
	if err == nil || !strings.Contains(err.Error(), "'?'") {
		t.Fatalf("Open: %v, want a refusal of '?'", err)
	}
}

// TestDatabaseFileIsPrivate checks the database file that Open creates as Open checks an existing one: on Windows it
// has an access list for the user, SYSTEM, and Administrators only, whatever the temp folder gives.
func TestDatabaseFileIsPrivate(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	path := filepath.Join(dir, "mirror.db")
	mustClose(t, mustOpen(t, path, writeKey(t, dir, "database.key")))
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := fileperm.Check(f); err != nil {
		t.Errorf("Check of the new database file: %v", err)
	}
}

func TestCreateFileError(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	key := writeKey(t, dir, "database.key")
	// A NUL byte is refused by the call that creates the file, after the folder exists.
	_, err := Open(filepath.Join(dir, "mirror\x00.db"), key, testOptions)
	if err == nil || !strings.Contains(err.Error(), "create database file") || strings.Contains(err.Error(), dir) {
		t.Fatalf("Open of a name with a NUL byte: %v", err)
	}
}

func TestPing(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	if err := s.Ping(context.Background()); err != nil {
		t.Errorf("Ping of an open database = %v", err)
	}
	mustClose(t, s)
	if err := s.Ping(context.Background()); err == nil {
		t.Error("Ping of a closed database passes")
	}
}

// TestStoresOpenAndCloseAtOnce opens and closes stores from several goroutines at once. xts.Register copies the VFS
// of the system while the registration or the removal of another VFS changes it, so with -race the race detector
// reports them unless vfsMu orders them.
func TestStoresOpenAndCloseAtOnce(t *testing.T) {
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 4 {
		dir := tempDir(t)
		key := writeKey(t, dir, "database.key")
		wg.Go(func() {
			for range 2 {
				s, err := Open(filepath.Join(dir, "mirror.db"), key, testOptions)
				if err == nil {
					err = s.Close()
				}
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
}

// TestOpenCreatesDataFolder opens a database in a folder that does not exist yet. Open creates it and its parent
// private, so that the journal files and the backups that SQLite and mirror write next to the database are private.
func TestOpenCreatesDataFolder(t *testing.T) {
	base := tempDir(t)
	keyFile := writeKey(t, base, "database.key")
	data := filepath.Join(base, "mirror-data", "db")
	s := mustOpen(t, filepath.Join(data, "mirror.db"), keyFile)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Dir(data), data} {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		err = fileperm.Check(f)
		_ = f.Close()
		if err != nil {
			t.Errorf("Check of %s: %v", filepath.Base(p), err)
		}
	}
}

func TestOpenDataFolderBelowFile(t *testing.T) {
	base := tempDir(t)
	keyFile := writeKey(t, base, "database.key")
	_, err := Open(filepath.Join(keyFile, "db", "mirror.db"), keyFile, testOptions)
	want := "create the folder " + filepath.Join(keyFile, "db") + " of database file mirror.db"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Open below a file: %v, want a refusal to create the folder, named in full", err)
	}
}
