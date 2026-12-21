// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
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
	// An operator on the host, as the local socket names one: the account and the process.
	operator := auth.LocalActor("test").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
	_, err = r.n.accounts.CreateUser(context.Background(), operator, auth.NewUser{Name: "alice",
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

// TestServeWithOpenParents: only the folders mirror owns must be private. A parent that others may open, such as
// /srv with mode 0755, does not stop the start.
func TestServeWithOpenParents(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the folder rights on Windows are access lists; internal/fileperm tests them")
	}
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0o755); err != nil {
		t.Fatal(err)
	}
	// The umask can take bits off the mode of Mkdir.
	if err := os.Chmod(data, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, stderr := serveOnce(t, testConfig(t, root, "")); code != exitOK {
		t.Fatalf("exit code %d with an open parent:\n%s", code, stderr)
	}
	for _, dir := range []string{"storage", "db", "ca"} {
		if info, err := os.Stat(filepath.Join(data, dir)); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("folder %s: %v, %v; want mode 0700", dir, info, err)
		}
	}
}

func TestEnsureFolderNamesTheFolder(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	writeAt(t, file, "")
	dir := filepath.Join(file, "sub")
	if err := ensureFolder(dir); err == nil || !strings.Contains(err.Error(), dir) {
		t.Errorf("ensureFolder below a file = %v, want an error that names %s", err, dir)
	}
	if _, err := ensureKey(filepath.Join(dir, "mirror.db"), filepath.Join(dir, "database.key")); err == nil {
		t.Error("a key file is created below a file")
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

func TestDataFileErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	writeAt(t, file, "")
	below := filepath.Join(file, "x")
	if _, err := ensureKey(filepath.Join(t.TempDir(), "mirror.db"), below); err == nil {
		t.Error("a key path below a file passes")
	}
	if _, err := ensureKey(below, filepath.Join(t.TempDir(), "database.key")); err == nil {
		t.Error("a database path below a file passes")
	}
	if _, _, err := loadNodeID(below); err == nil {
		t.Error("a node id below a file is read")
	}
	if runtime.GOOS == "windows" {
		return
	}
	open := filepath.Join(t.TempDir(), nodeIDFile)
	if err := os.WriteFile(open, []byte("abc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadNodeID(open); err == nil {
		t.Error("a node id file that others can read passes")
	}
}

func TestWritePrivateNeverReplaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := writePrivate(path, "one"); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(path, "two"); err == nil {
		t.Error("writePrivate replaced a file")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "one\n" {
		t.Errorf("file holds %q, %v", data, err)
	}
}

func TestBelowFolder(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	writeAt(t, file, "")
	if err := belowFolder(filepath.Join(dir, "a", "b")); err != nil {
		t.Errorf("missing folders below a folder: %v", err)
	}
	for _, p := range []string{file, filepath.Join(file, "a")} {
		if err := belowFolder(p); err == nil || err.Error() != file+" is a file, not a folder" {
			t.Errorf("belowFolder(%s) = %v, want an error that names %s", p, err, file)
		}
	}
}

// TestUnreadableFolder: a folder mirror may not search is an error, not a missing file.
func TestUnreadableFolder(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder mode that the user cannot search")
	}
	closed := filepath.Join(t.TempDir(), "closed")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	if _, err := exists(filepath.Join(closed, "database.key")); err == nil ||
		!strings.Contains(err.Error(), "cannot read database.key") {
		t.Errorf("exists in a closed folder = %v", err)
	}
	if err := belowFolder(filepath.Join(closed, "a", "b")); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Errorf("belowFolder in a closed folder = %v", err)
	}
}

func TestActorOf(t *testing.T) {
	cases := []struct {
		name string
		u    *user.User
		err  error
		want string
	}{
		{"name", &user.User{Username: "ops", Uid: "1000"}, nil, "local:ops"},
		{"no name", &user.User{Uid: "1000"}, nil, "local:1000"},
		{"no id", &user.User{Username: "ops"}, nil, "local:unknown"},
		{"error", nil, errors.New("no passwd"), "local:unknown"},
		{"control character", &user.User{Username: "a\x01", Uid: "\x01"}, nil, "local:unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := actorOf(func() (*user.User, error) { return c.u, c.err })
			if got != c.want {
				t.Fatalf("actorOf = %q, want %q", got, c.want)
			}
		})
	}
}

func TestCredential(t *testing.T) {
	setUpstreamToken(t)
	t.Setenv("MIRROR_TEST_BAD_TOKEN", "a b")
	env := func(name string) config.SecretRef { return config.SecretRef{Kind: "env", Target: name} }
	cases := []struct {
		name string
		mc   config.Mirror
		zero bool
		want string
	}{
		{"none", config.Mirror{UpstreamAuth: "none"}, true, ""},
		{"unset", config.Mirror{}, true, ""},
		{"bearer", config.Mirror{UpstreamAuth: "bearer", UpstreamSecret: env("MIRROR_TEST_UPSTREAM_TOKEN")}, false, ""},
		{"basic", config.Mirror{UpstreamAuth: "basic", UpstreamUser: "ci",
			UpstreamSecret: env("MIRROR_TEST_UPSTREAM_TOKEN")}, false, ""},
		{"missing secret", config.Mirror{UpstreamAuth: "bearer", UpstreamSecret: env("MIRROR_TEST_NONE")}, true,
			"upstream_secret: the environment variable MIRROR_TEST_NONE is not set or is empty"},
		{"bad token", config.Mirror{UpstreamAuth: "bearer", UpstreamSecret: env("MIRROR_TEST_BAD_TOKEN")}, true,
			"upstream_auth: bearer credential"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := credential(&c.mc)
			switch {
			case c.want == "" && err != nil:
				t.Fatal(err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("credential: %v, want %q", err, c.want)
			case got.IsZero() != c.zero:
				t.Fatalf("credential is zero: %v, want %v", got.IsZero(), c.zero)
			case err != nil && strings.Contains(err.Error(), "a b"):
				t.Fatal("the error holds the secret")
			}
		})
	}
	s := config.Defaults()
	s.Mirrors["m"] = &config.Mirror{Type: "npm", Upstream: "https://npm.corp.example/", UpstreamAuth: "bearer",
		UpstreamSecret: env("MIRROR_TEST_NONE")}
	ads, err := newAdapters(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := upstreamClients(s, ads); err == nil || !strings.Contains(err.Error(), "upstream_secret") {
		t.Fatalf("upstreamClients without the secret: %v", err)
	}
}
