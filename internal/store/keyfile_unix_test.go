// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestKeyFileRights(t *testing.T) {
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
			dir := t.TempDir()
			keyFile := writeKey(t, dir, "database.key")
			// Chmod, because the umask may clear bits that WriteFile asks for.
			if err := os.Chmod(keyFile, c.mode); err != nil {
				t.Fatal(err)
			}
			s, err := Open(filepath.Join(dir, "mirror.db"), keyFile)
			if c.ok {
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				mustClose(t, s)
				return
			}
			if !errors.Is(err, ErrKeyFileRights) {
				t.Fatalf("Open: %v, want ErrKeyFileRights", err)
			}
		})
	}
}

func TestDatabaseFileMode(t *testing.T) {
	dir := t.TempDir()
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
