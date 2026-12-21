// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package privatefile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// TestOpen: a private regular file opens; anything else fails with an error that names the file, not its folder.
func TestOpen(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "key")
	f, err := fileperm.Create(good)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f, info, err := Open("key file", good)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("Open = %v, %v", info, err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		path string
		want string
	}{
		"missing": {filepath.Join(dir, "none"), "key file none: "},
		"folder":  {dir, "is not a regular file"},
	} {
		_, _, err := Open("key file", c.path)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), filepath.Dir(dir)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := Open("key file", filepath.Join(dir, "none")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v, want fs.ErrNotExist", err)
	}
}

// TestPathless: an error of the os package loses its path and keeps its cause; any other error stays.
func TestPathless(t *testing.T) {
	_, err := os.Open(filepath.Join(t.TempDir(), "none"))
	if got := Pathless(err); !errors.Is(got, fs.ErrNotExist) || strings.Contains(got.Error(), "none") {
		t.Errorf("Pathless = %v", got)
	}
	plain := errors.New("plain")
	if Pathless(plain) != plain {
		t.Error("Pathless changed an error without a path")
	}
}

// TestSyncDir: a folder syncs; a missing one fails without its path, except on Windows, where a sync does nothing.
func TestSyncDir(t *testing.T) {
	dir := t.TempDir()
	if err := SyncDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := SyncDir(filepath.Join(dir, "none")); err != nil && strings.Contains(err.Error(), "none") {
		t.Errorf("SyncDir of a missing folder: %v", err)
	}
}
