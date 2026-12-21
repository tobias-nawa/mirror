// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// openNode returns a node with an open database in a temp folder and the default settings.
func openNode(t *testing.T) *node {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "database.key")
	st := openCopy(t, filepath.Join(dir, "db", "mirror.db"), key)
	t.Cleanup(func() { _ = st.Close() })
	bs, err := blob.Open(filepath.Join(dir, "storage"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bs.Close() })
	return &node{log: slog.New(slog.NewTextHandler(io.Discard, nil)), live: config.NewLive(config.Defaults()), st: st, blobs: bs,
		nodeID: "node-1", paths: dataPaths{database: filepath.Join(dir, "db", "mirror.db")}}
}

func TestOpenCoreErrors(t *testing.T) {
	t.Parallel()
	n := openNode(t)
	n.nodeID = "Not An Id"
	if err := n.openCore(startOptions{}); err == nil || !strings.Contains(err.Error(), "node id") {
		t.Errorf("a bad node id: %v", err)
	}
	n = openNode(t)
	// The config check refuses this upstream; the client refuses it again.
	n.settings().Mirrors["npmjs"] = &config.Mirror{Type: "npm", Upstream: "http://registry.example/"}
	if err := n.openCore(startOptions{}); err == nil || !strings.Contains(err.Error(), "mirrors.npmjs") {
		t.Errorf("a plain HTTP upstream: %v", err)
	}
}

func TestOpenPortsErrors(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(*config.Settings){
		"port":         func(s *config.Settings) { s.Repository.Port = 0 },
		"no addresses": func(s *config.Settings) { s.Repository.Addresses = nil },
	} {
		t.Run(name, func(t *testing.T) {
			n := openNode(t)
			if err := n.openCore(startOptions{}); err != nil {
				t.Fatal(err)
			}
			edit(n.settings())
			if err := n.openPorts(true); err == nil || !strings.Contains(err.Error(), "repository") {
				t.Errorf("openPorts = %v, want an error for the repository port", err)
			}
		})
	}
}

func TestFirstStartErrors(t *testing.T) {
	t.Parallel()
	n := openNode(t)
	n.paths.database = filepath.Join(t.TempDir(), "missing", "mirror.db")
	if err := n.firstStart(); err == nil || !strings.Contains(err.Error(), setupCodeFile) {
		t.Errorf("a setup code in a missing folder: %v", err)
	}
	if err := n.st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.firstStart(); err == nil {
		t.Error("a closed database gives no error")
	}
}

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
