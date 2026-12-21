// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// TestOpenCreatesDataFolder opens a database in a folder that does not exist yet. Open creates it and its parent
// private, so that the journal files and the backups that SQLite and mirror write next to the database are private.
func TestOpenCreatesDataFolder(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	base := tempDir(t)
	keyFile := writeKey(t, base, "database.key")
	_, err := Open(filepath.Join(keyFile, "db", "mirror.db"), keyFile, testOptions)
	want := "create the folder " + filepath.Join(keyFile, "db") + " of database file mirror.db"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Open below a file: %v, want a refusal to create the folder, named in full", err)
	}
}
