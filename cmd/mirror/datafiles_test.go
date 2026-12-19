// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
)

func TestServeSetupCode(t *testing.T) {
	path := testConfig(t, t.TempDir(), "")
	up := newFakeRegistry(t)
	r := startServe(t, path, up)
	code := filepath.Join(filepath.Dir(r.n.paths.database), setupCodeFile)
	data, err := os.ReadFile(code)
	if err != nil {
		t.Fatal(err)
	}
	// 128 bits in hex and a line break.
	if len(data) != 2*randomBytes+1 || !validNodeID(strings.TrimSpace(string(data))) {
		t.Errorf("setup code file holds %q", data)
	}
	if strings.Contains(r.stderr.String(), strings.TrimSpace(string(data))) {
		t.Error("the log shows the setup code")
	}
	if info, err := os.Stat(code); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("setup code file: %v, %v", info, err)
	}
	_, err = r.n.accounts.CreateUser(context.Background(), auth.LocalActor("test"), auth.NewUser{Name: "alice",
		Role: auth.Admin, Password: randomHex()})
	if err != nil {
		t.Fatal(err)
	}
	r.stop()

	startServe(t, path, up)
	if _, err := os.Stat(code); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the setup code is left after the first user: %v", err)
	}
}

func TestEnsureKey(t *testing.T) {
	dir := t.TempDir()
	db, key := filepath.Join(dir, "mirror.db"), filepath.Join(dir, "keys", "database.key")
	created, err := ensureKey(db, key)
	if err != nil || !created {
		t.Fatalf("first start: created %v, %v", created, err)
	}
	if created, err := ensureKey(db, key); err != nil || created {
		t.Errorf("second start: created %v, %v", created, err)
	}
	writeAt(t, db, "")
	if _, err := ensureKey(db, filepath.Join(dir, "other.key")); err == nil ||
		!strings.Contains(err.Error(), "Restore the key file") {
		t.Errorf("database without its key: %v", err)
	}
}

func TestLoadNodeID(t *testing.T) {
	path := filepath.Join(t.TempDir(), nodeIDFile)
	id, created, err := loadNodeID(path)
	if err != nil || !created || !validNodeID(id) {
		t.Fatalf("first start: %q, created %v, %v", id, created, err)
	}
	again, created, err := loadNodeID(path)
	if err != nil || created || again != id {
		t.Errorf("second start: %q, created %v, %v; want %q", again, created, err, id)
	}
	if _, _, err := loadNodeID(t.TempDir()); err == nil {
		t.Error("a folder in place of the file is read as a node id")
	}
}

func TestValidNodeID(t *testing.T) {
	for id, want := range map[string]bool{
		"0f3a-b9": true, "": false, strings.Repeat("a", 65): false, "Node": false, "a b": false, "a_b": false,
	} {
		if got := validNodeID(id); got != want {
			t.Errorf("validNodeID(%q) = %v, want %v", id, got, want)
		}
	}
}

func TestPrivateFolderRefusesAnOpenFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the folder rights on Windows are access lists; internal/fileperm tests them")
	}
	dir := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The umask can take bits off the mode of Mkdir.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := privateFolder(dir); err == nil {
		t.Error("a folder that others can open passes")
	}
	if _, err := ensureKey(filepath.Join(dir, "mirror.db"), filepath.Join(dir, "database.key")); err == nil {
		t.Error("a key file is created in a folder that others can open")
	}
}

func TestPathless(t *testing.T) {
	err := &fs.PathError{Op: "open", Path: "/secret/place", Err: fs.ErrPermission}
	if got := pathless(err); got != fs.ErrPermission {
		t.Errorf("pathless = %v", got)
	}
	other := errors.New("other")
	if got := pathless(other); got != other {
		t.Errorf("pathless = %v", got)
	}
}
