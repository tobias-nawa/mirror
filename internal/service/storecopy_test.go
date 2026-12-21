// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/store"
)

// migrated is a new database with every migration applied, and its key, made once per test binary. A new database
// applies each migration in a commit of its own, and on the Windows runner of CI a commit takes about 0.1 s
// (issue #303). A copy of this one needs no commit. The tests of package store check the migrations.
var migrated struct {
	once    sync.Once
	db, key []byte
	err     error
}

// openCopy opens a copy of the migrated database at db, with its key at key. The folder of db must not exist: it is
// created with mode 0700, and on Windows it inherits the access list of the temp folder, which gives access only to
// the user, SYSTEM, and Administrators. Open refuses a folder that others can open.
func openCopy(t testing.TB, db, key string) *store.Store {
	t.Helper()
	migrated.once.Do(func() { migrated.db, migrated.key, migrated.err = createMigrated(t.TempDir()) })
	if migrated.err != nil {
		t.Fatal(migrated.err)
	}
	if err := os.MkdirAll(filepath.Dir(db), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, migrated.key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db, migrated.db, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(db, key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// createMigrated creates a database and its key in dir and returns the bytes of both.
func createMigrated(dir string) (db, key []byte, err error) {
	keyFile, dbFile := filepath.Join(dir, "database.key"), filepath.Join(dir, "data", "mirror.db")
	if err := store.CreateKey(keyFile); err != nil {
		return nil, nil, err
	}
	st, err := store.Open(dbFile, keyFile, store.Options{Version: "test"})
	if err != nil {
		return nil, nil, err
	}
	if err := st.Close(); err != nil {
		return nil, nil, err
	}
	if key, err = os.ReadFile(keyFile); err != nil {
		return nil, nil, err
	}
	db, err = os.ReadFile(dbFile)
	return db, key, err
}

// addRow adds an entry to the database as another node or an older build could have, without the checks of the
// API.
func addRow(t *testing.T, st *store.Store, list store.EntryList, e store.PolicyEntry) store.PolicyEntry {
	t.Helper()
	err := st.WriteAgreed(context.Background(), func(a *store.Agreed) error {
		var err error
		e, err = a.AddPolicyEntry(context.Background(), list, e)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}
