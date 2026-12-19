// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWindowsRefusesKeyFile checks that Open fails closed on Windows: it cannot tell yet who can read the key file
// (issue #121), so a key that others can read never opens the database.
func TestWindowsRefusesKeyFile(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "mirror.db")
	_, err := Open(db, writeKey(t, dir, "database.key"), testOptions)
	if !errors.Is(err, errors.ErrUnsupported) || !strings.Contains(err.Error(), "#121") {
		t.Fatalf("Open: %v, want a refusal that names issue #121", err)
	}
	if strings.Contains(err.Error(), dir) {
		t.Errorf("the error %q shows the folder", err)
	}
	if _, err := os.Stat(db); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a database file was created: %v", err)
	}
}
