// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
)

// credentialsMirror gives the mirror npmjs of testConfig a bearer token from the environment.
const credentialsMirror = "upstream_auth = \"bearer\"\nupstream_secret = \"env:MIRROR_TEST_UPSTREAM_TOKEN\"\n"

// setUpstreamToken sets the token of credentialsMirror, built at run time.
func setUpstreamToken(t *testing.T) {
	t.Setenv("MIRROR_TEST_UPSTREAM_TOKEN", strings.Repeat("t", 24))
}

// storedFiles returns the content of every file below the area folder of the storage folder under root, by name.
func storedFiles(t *testing.T, root, area string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	dir := filepath.Join(root, "data", "storage", area)
	err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(p)
		out[filepath.Base(p)] = b
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return out
}

func TestConfigKeyNamesMatchBlob(t *testing.T) {
	if config.BlobKeyFileName != blob.KeyFileName || config.BlobKeyIDFileName != blob.KeyIDFileName {
		t.Fatal("config checks other file names than blob uses")
	}
}

// TestServeEncryptsFilesOfUpstreamsWithCredentials pulls a file through a mirror whose upstream needs credentials:
// the disk holds ciphertext, the client gets the plain file. Then a start with another key is refused and moves no
// blob, and mirror storage replace-key moves the blob to quarantine and leaves the entry for the next start.
func TestServeEncryptsFilesOfUpstreamsWithCredentials(t *testing.T) {
	setUpstreamToken(t)
	root := t.TempDir()
	path := testConfig(t, root, credentialsMirror+pullWithoutToken)
	r := startServe(t, path, newFakeRegistry(t))
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), "", http.StatusOK, demoFile)
	r.stop()
	wantEncrypted(t, root)
	refuseOtherKeys(t, root, path)

	stdout, errOut, code := call("storage", "replace-key", "--config", path, "--yes")
	if code != exitOK || !strings.Contains(stdout, "moved 1 encrypted blobs to quarantine") {
		t.Fatalf("replace-key: exit code %d, stdout %q, stderr %q", code, stdout, errOut)
	}
	if len(storedFiles(t, root, "blobs")) != 0 || len(storedFiles(t, root, "quarantine")) != 1 {
		t.Fatal("replace-key did not move the blob to quarantine")
	}

	// The next start writes the entry, removes the file, and fetches the file again.
	r = startServe(t, path, newFakeRegistry(t))
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), "", http.StatusOK, demoFile)
	entries := auditEntries(t, r, audit.StorageKeyReplace)
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Actor, "local:") ||
		!strings.Contains(string(entries[0].Details), `"name":"moved","value":"1"`) ||
		!strings.Contains(string(entries[0].Details), `"name":"complete","value":"true"`) {
		t.Fatalf("storage.key-replace entries: %+v", entries)
	}
	if _, err := os.Stat(filepath.Join(root, "data", "db", keyReplacedFile)); err == nil {
		t.Fatal("the start left the key-replaced file")
	}
	r.stop()
	if len(storedFiles(t, root, "blobs")) != 1 {
		t.Fatal("the file was not fetched again")
	}
}

// demoFile is the content of demo 1.0.0 in the fake registry.
const demoFile = "tgz demo 1.0.0"

// wantEncrypted checks that the one blob under root is demoFile in the encrypted format.
func wantEncrypted(t *testing.T, root string) {
	t.Helper()
	blobs := storedFiles(t, root, "blobs")
	if len(blobs) != 1 {
		t.Fatalf("the storage folder holds %d blobs, want 1", len(blobs))
	}
	for name, b := range blobs {
		if !bytes.HasPrefix(b, []byte("mirror-blob-aead")) || bytes.Contains(b, []byte(demoFile)) {
			t.Fatalf("blob %s is not encrypted", name)
		}
		if int64(len(b)) != blob.SealedSize(int64(len(demoFile))) {
			t.Fatalf("blob %s has %d bytes, want %d", name, len(b), blob.SealedSize(int64(len(demoFile))))
		}
	}
}

// refuseOtherKeys starts mirror with another key and without a key: both starts stop, and no blob moves. It leaves
// no key file.
func refuseOtherKeys(t *testing.T, root, path string) {
	t.Helper()
	keyPath := filepath.Join(root, "data", "db", blob.KeyFileName)
	good, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := blob.CreateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	code, stderr := serveOnce(t, path)
	if code != exitFail || !strings.Contains(stderr, "blob.key does not belong to the storage folder. Restore blob.key") ||
		bytes.Contains([]byte(stderr), good) {
		t.Fatalf("start with another key: exit code %d, stderr:\n%s", code, stderr)
	}
	if got := storedFiles(t, root, "blobs"); len(got) != 1 || len(storedFiles(t, root, "quarantine")) != 0 {
		t.Fatal("a start with another key moved a blob")
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	code, stderr = serveOnce(t, path)
	if code != exitFail || !strings.Contains(stderr, "blob.key next to the key file does not exist") {
		t.Fatalf("start without the key: exit code %d, stderr:\n%s", code, stderr)
	}
	if _, err := os.Stat(keyPath); err == nil {
		t.Fatal("the start created a key for a folder with a key id")
	}
}

// TestServeStoresPlainFilesWithoutCredentials: a mirror without credentials keeps its files plain, and the first
// start creates the key file anyway, so a mirror added later with credentials finds it.
func TestServeStoresPlainFilesWithoutCredentials(t *testing.T) {
	root := t.TempDir()
	r := startServe(t, testConfig(t, root, pullWithoutToken), newFakeRegistry(t))
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), "", http.StatusOK, demoFile)
	r.stop()
	for name, b := range storedFiles(t, root, "blobs") {
		if string(b) != demoFile {
			t.Fatalf("blob %s is not the plain file", name)
		}
	}
	if _, err := blob.ReadKey(filepath.Join(root, "data", "db", blob.KeyFileName)); err != nil {
		t.Fatalf("the first start did not create the key file: %v", err)
	}
}

func TestStorageCommand(t *testing.T) {
	root := t.TempDir()
	path := testConfig(t, root, "")
	runCases(t, []cmdCase{
		{name: "no command", args: []string{"storage"}, wantCode: exitUsage, wantStderr: "Usage: mirror storage"},
		{name: "help", args: []string{"storage", "help"}, wantCode: exitOK, wantStdout: "replace-key"},
		{name: "unknown", args: []string{"storage", "shrink"}, wantCode: exitUsage,
			wantStderr: `unknown command "storage shrink"`},
		{name: "flag help", args: []string{"storage", "replace-key", "-h"}, wantCode: exitOK, wantStderr: "-yes"},
		{name: "argument", args: []string{"storage", "replace-key", "x"}, wantCode: exitUsage,
			wantStderr: "unexpected argument"},
		{name: "missing file", args: []string{"storage", "replace-key", "--config", filepath.Join(root, "none.toml")},
			wantCode: exitFail, wantStderr: "cannot read the config file"},
		{name: "broken file", args: []string{"storage", "replace-key", "--config", writeFile(t, "bad.toml", "x")},
			wantCode: exitFail, wantStderr: "bad.toml"},
	})
	answering(t, "", false)
	_, stderr, code := call("storage", "replace-key", "--config", path)
	if code != exitFail || !strings.Contains(stderr, "no terminal to ask; pass --yes") {
		t.Fatalf("without a terminal: %d %q", code, stderr)
	}
	answering(t, "n\n", true)
	_, stderr, code = call("storage", "replace-key", "--config", path)
	if code != exitFail || !strings.Contains(stderr, "Replace the key of encrypted blobs?") ||
		!strings.Contains(stderr, "canceled; nothing changed") {
		t.Fatalf("answer n: %d %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(root, "data", "db", blob.KeyFileName)); err == nil {
		t.Fatal("a canceled run wrote a key")
	}
	answering(t, "y\n", true)
	stdout, stderr, code := call("storage", "replace-key", "--config", path)
	if code != exitOK || !strings.Contains(stdout, "moved 0 encrypted blobs") {
		t.Fatalf("answer y: %d %q %q", code, stdout, stderr)
	}
}

// TestStorageReplaceKeyWhileRunning: the command takes the lock of the storage folder, so it changes nothing while
// mirror runs.
func TestStorageReplaceKeyWhileRunning(t *testing.T) {
	root := t.TempDir()
	path := testConfig(t, root, "")
	r := startServe(t, path, newFakeRegistry(t))
	keyPath := filepath.Join(root, "data", "db", blob.KeyFileName)
	before, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	_, stderr, code := call("storage", "replace-key", "--config", path, "--yes")
	if code != exitFail || !strings.Contains(stderr, "mirror runs with this storage folder. Stop it first") {
		t.Fatalf("replace-key while mirror runs: %d %q", code, stderr)
	}
	if after, err := os.ReadFile(keyPath); err != nil || !bytes.Equal(before, after) {
		t.Fatal("the key file changed")
	}
	if _, err := os.Stat(filepath.Join(root, "data", "db", keyReplacedFile)); err == nil {
		t.Fatal("a refused run left the key-replaced file")
	}
	r.stop()
}

func TestKeyReplacedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, keyReplacedFile)
	if _, found, err := readKeyReplaced(path); found || err != nil {
		t.Fatalf("no file: %v %v", found, err)
	}
	m := keyReplaced{moved: 3, complete: true, actor: "local:ops"}
	if err := writeKeyReplaced(path, m); err != nil {
		t.Fatal(err)
	}
	got, found, err := readKeyReplaced(path)
	if err != nil || !found || got.moved != 3 || !got.complete || got.actor != "local:ops" {
		t.Fatalf("read back: %+v %v %v", got, found, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readKeyReplaced(path); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a folder: %v", err)
	}
	if err := writeKeyReplaced(filepath.Join(dir, "missing", keyReplacedFile), m); err == nil {
		t.Fatal("write into a missing folder")
	}
}

func TestKeyReplacedFileDamaged(t *testing.T) {
	path := filepath.Join(t.TempDir(), keyReplacedFile)
	m := keyReplaced{moved: 3, complete: true, actor: "local:ops"}
	good := m.encode()
	cases := []struct {
		name string
		edit func([]byte) []byte
	}{
		{"short", func(b []byte) []byte { return b[:len(b)-1] }},
		{"long", func(b []byte) []byte { return append(b, 0) }},
		{"magic", func(b []byte) []byte { b[0] = 'x'; return b }},
		{"complete flag", func(b []byte) []byte { b[32] = 2; return b }},
		{"no actor", func(b []byte) []byte { b[33], b[34] = 0, 0; return b }},
		{"long actor", func(b []byte) []byte { b[33], b[34] = 0xff, 0xff; return b }},
		{"padding", func(b []byte) []byte { b[len(b)-1] = 1; return b }},
		{"negative count", func(b []byte) []byte { b[24] = 0x80; return b }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := os.WriteFile(path, c.edit(slices.Clone(good)), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := readKeyReplaced(path); err == nil {
				t.Fatal("readKeyReplaced accepted a damaged file")
			}
		})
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

func TestAuditKeyReplacedRefusesADamagedFile(t *testing.T) {
	n := openNode(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(n.paths.database), keyReplacedFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := n.auditKeyReplaced(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "Run mirror storage replace-key again") {
		t.Fatalf("auditKeyReplaced: %v", err)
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
