// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package certs

import (
	"os"
	"path/filepath"
	"testing"
)

// TestFileSystemErrors reaches the errors of the file system that are neither a missing file nor a refused mode:
// a path below a file, a folder that cannot be searched, and a file that cannot be opened.
func TestFileSystemErrors(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the modes that this test relies on")
	}
	file := filepath.Join(t.TempDir(), "file")
	write(t, file, nil)
	below := filepath.Join(file, "x")
	if _, err := exists(below, "x"); err == nil {
		t.Error("exists: no error for a path below a file")
	}
	if err := checkDirAt(below); err == nil {
		t.Error("checkDirAt: no error for a path below a file")
	}
	if _, err := readFile(below, "x", false); err == nil {
		t.Error("readFile: no error for a path below a file")
	}
	wantErr(t, writeNew(below, "x", nil, 0o600), "certs: x: ")
	wantErr(t, CheckFree(below), "certs: CA folder: ")

	_, dir, clock := newTestCA(t)
	cert := filepath.Join(dir, certFileName)
	chmod(t, cert, 0)
	_, err := Load(dir, Options{Now: clock.now})
	wantErr(t, err, "certs: ca.crt: ")
	chmod(t, cert, 0o644)

	// A folder without the right to search it: its files cannot be looked up, and no lock can be taken.
	chmod(t, dir, 0o600)
	_, err = Load(dir, Options{Now: clock.now})
	wantErr(t, err, "certs: ca.crt: ")
	_, _, err = Replace(dir, defaultNames, Options{Now: clock.now})
	wantErr(t, err, "certs: ca.lock: ")
	chmod(t, dir, 0)
	wantErr(t, checkDirAt(dir), "certs: CA folder: ")
	chmod(t, dir, 0o700)
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o700) })
}
