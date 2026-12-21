// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestKeyFileRights(t *testing.T) {
	t.Parallel()
	cases := []struct {
		mode os.FileMode
		ok   bool
	}{
		{0o600, true},
		{0o400, true},
		{0o640, false},
		{0o604, false},
		{0o644, false},
		{0o660, false},
		{0o602, false},
	}
	for _, c := range cases {
		t.Run(c.mode.String(), func(t *testing.T) {
			dir := tempDir(t)
			keyFile := writeKey(t, dir, "database.key")
			// Chmod, because the umask may clear bits that WriteFile asks for.
			if err := os.Chmod(keyFile, c.mode); err != nil {
				t.Fatal(err)
			}
			s, err := Open(filepath.Join(dir, "mirror.db"), keyFile, testOptions)
			if c.ok {
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				mustClose(t, s)
				return
			}
			if !errors.Is(err, ErrFileRights) {
				t.Fatalf("Open: %v, want ErrFileRights", err)
			}
		})
	}
}

func TestDatabaseFileMode(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	path := filepath.Join(dir, "mirror.db")
	mustClose(t, mustOpen(t, path, writeKey(t, dir, "database.key")))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("database file has mode %04o, want 0600", perm)
	}
}

// TestKeyFileFIFO puts a FIFO in place of the key file. An open of a FIFO for reading waits for a writer, so Open
// must refuse it without opening it.
func TestKeyFileFIFO(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	fifo := filepath.Join(dir, "database.key")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Open(filepath.Join(dir, "mirror.db"), fifo, testOptions)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("Open: %v, want a refusal of the FIFO", err)
		}
	case <-time.After(10 * time.Second):
		// A writer releases the waiting open, so the goroutine ends with the test.
		if w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		t.Fatal("Open waited for a writer of the FIFO")
	}
}

// TestDatabaseFileRights refuses an existing database file that others can read or change: the encryption hides
// the content, but whoever can write the file can damage it or put back an older copy (concept 03, Database file).
func TestDatabaseFileRights(t *testing.T) {
	t.Parallel()
	cases := []struct {
		mode os.FileMode
		ok   bool
	}{
		{0o600, true},
		{0o640, false},
		{0o604, false},
		{0o644, false},
		{0o660, false},
		{0o602, false},
		{0o666, false},
	}
	for _, c := range cases {
		t.Run(c.mode.String(), func(t *testing.T) {
			dir := tempDir(t)
			keyFile := writeKey(t, dir, "database.key")
			path := filepath.Join(dir, "mirror.db")
			mustClose(t, mustOpen(t, path, keyFile))
			if err := os.Chmod(path, c.mode); err != nil {
				t.Fatal(err)
			}
			s, err := Open(path, keyFile, testOptions)
			if c.ok {
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				mustClose(t, s)
				return
			}
			if !errors.Is(err, ErrFileRights) {
				t.Fatalf("Open: %v, want ErrFileRights", err)
			}
			if !strings.Contains(err.Error(), "database file mirror.db") || strings.Contains(err.Error(), dir) {
				t.Errorf("the error %q must name the database file and not its folder", err)
			}
		})
	}
}

func TestDatabaseFileLink(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	keyFile := writeKey(t, dir, "database.key")
	target := filepath.Join(dir, "target.db")
	mustClose(t, mustOpen(t, target, keyFile))
	link := filepath.Join(dir, "mirror.db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	_, err := Open(link, keyFile, testOptions)
	if err == nil || !strings.Contains(err.Error(), "database file mirror.db is a symbolic link") {
		t.Fatalf("Open: %v, want a refusal of the link", err)
	}
}

// TestDataFolderRights opens a database in an existing folder that gives rights to the group or others. Open must
// refuse it before it creates the database file: another user could swap a journal file there.
func TestDataFolderRights(t *testing.T) {
	t.Parallel()
	for _, mode := range []os.FileMode{0o750, 0o705, 0o770, 0o755} {
		t.Run(mode.String(), func(t *testing.T) {
			base := tempDir(t)
			keyFile := writeKey(t, base, "database.key")
			data := filepath.Join(base, "data")
			if err := os.Mkdir(data, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(data, mode); err != nil {
				t.Fatal(err)
			}
			db := filepath.Join(data, "mirror.db")
			_, err := Open(db, keyFile, testOptions)
			if !errors.Is(err, ErrFileRights) || !strings.Contains(err.Error(), "folder "+data+" of database file mirror.db") ||
				!strings.Contains(err.Error(), "run chmod 700 on it") {
				t.Fatalf("Open in a folder with mode %v: %v, want ErrFileRights with the advice", mode, err)
			}
			if _, err := os.Stat(db); !os.IsNotExist(err) {
				t.Errorf("a database file was created: %v", err)
			}
		})
	}
}

// TestDataFolderNotReadable opens a database in a folder that mirror may enter but not read. Its rights cannot be
// checked on an open handle, so Open refuses it, names the folder, and creates no database file.
func TestDataFolderNotReadable(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root reads a folder without read rights")
	}
	base := tempDir(t)
	keyFile := writeKey(t, base, "database.key")
	data := filepath.Join(base, "data")
	if err := os.Mkdir(data, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(data, 0o700) })
	db := filepath.Join(data, "mirror.db")
	_, err := Open(db, keyFile, testOptions)
	if err == nil || !strings.Contains(err.Error(), "open the folder "+data+" of database file mirror.db") {
		t.Fatalf("Open in a folder without read rights: %v, want a refusal that names the folder", err)
	}
	if err := os.Chmod(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Errorf("a database file was created: %v", err)
	}
}
