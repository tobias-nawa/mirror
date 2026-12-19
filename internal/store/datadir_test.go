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
	base := t.TempDir()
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
	base := t.TempDir()
	keyFile := writeKey(t, base, "database.key")
	_, err := Open(filepath.Join(keyFile, "db", "mirror.db"), keyFile, testOptions)
	if err == nil || !strings.Contains(err.Error(), "create the folder of database file mirror.db") {
		t.Fatalf("Open below a file: %v, want a refusal to create the folder", err)
	}
	if strings.Contains(err.Error(), base) {
		t.Errorf("the error %q shows the folder", err)
	}
}
