// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/fileperm"
	"github.com/tobias-nawa/mirror/internal/store"
)

// openNode returns a node with an open database in a temp folder and the default settings.
func openNode(t *testing.T) *node {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "db", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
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

// TestConfigCheckComparesTheKeyID: mirror config check passes the key that the start wrote the key id of, and
// refuses another key, as the start does.
func TestConfigCheckComparesTheKeyID(t *testing.T) {
	root := t.TempDir()
	path := testConfig(t, root, "")
	startServe(t, path, newFakeRegistry(t)).stop()
	if _, stderr, code := call("config", "check", "--config", path); code != exitOK {
		t.Fatalf("config check with the key of the folder: %d %q", code, stderr)
	}
	keyPath := filepath.Join(root, "data", "db", blob.KeyFileName)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := blob.CreateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := call("config", "check", "--config", path)
	if code != exitFail || !strings.Contains(stderr, "the key does not belong to the storage folder") {
		t.Fatalf("config check with another key: %d %q", code, stderr)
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
	wantEncrypted(t, root, []byte(demoFile))
	refuseOtherKeys(t, root, path)

	stdout, errOut, code := call("storage", "replace-key", "--config", path, "--yes")
	if code != exitOK || !strings.Contains(stdout, "deleted 1 encrypted blobs") {
		t.Fatalf("replace-key: exit code %d, stdout %q, stderr %q", code, stdout, errOut)
	}
	// The old ciphertext is deleted, not kept in quarantine, where a leaked old key would open it.
	if len(storedFiles(t, root, "blobs")) != 0 || len(storedFiles(t, root, "quarantine")) != 0 {
		t.Fatal("replace-key kept the old ciphertext")
	}
	record := readRecord(t, root)

	// The next start writes the entry, removes the file, and fetches the file again.
	r = startServe(t, path, newFakeRegistry(t))
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), "", http.StatusOK, demoFile)
	wantReplaceEntries(t, r, 1)
	r.stop()
	if len(storedFiles(t, root, "blobs")) != 1 {
		t.Fatal("the file was not fetched again")
	}
	// A start that stopped between the commit of the entry and the removal of the record finds the record again:
	// its run is logged already, so no second entry.
	writeRecord(t, root, record)
	r = startServe(t, path, newFakeRegistry(t))
	wantReplaceEntries(t, r, 1)
	r.stop()
}

// recordPath is the record of a key replacement in the storage folder under root.
func recordPath(root string) string { return filepath.Join(root, "data", "storage", "key-replaced") }

func readRecord(t *testing.T, root string) []byte {
	t.Helper()
	b, err := os.ReadFile(recordPath(root))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// writeRecord puts a copy of a record back, private as mirror writes it.
func writeRecord(t *testing.T, root string, b []byte) {
	t.Helper()
	f, err := fileperm.Create(recordPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// wantReplaceEntries checks the entries storage.key-replace and that the start removed the record.
func wantReplaceEntries(t *testing.T, r *running, n int) {
	t.Helper()
	entries := auditEntries(t, r, audit.StorageKeyReplace)
	if len(entries) != n {
		t.Fatalf("storage.key-replace entries: %d, want %d", len(entries), n)
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Actor, "local:") || !strings.Contains(string(e.Details), `"name":"removed","value":"1"`) ||
			!strings.Contains(string(e.Details), `"name":"run"`) {
			t.Fatalf("storage.key-replace entry: %+v %s", e, e.Details)
		}
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(r.n.paths.storage), "storage", "key-replaced")); err == nil {
		t.Fatal("the start left the record of the replacement")
	}
}

// TestServeLogsNoReplacementThatTookNoEffect: a replacement that stopped before it wrote the new key leaves a
// record whose key is not the key of the store. The start logs why, writes no entry, and removes the record.
func TestServeLogsNoReplacementThatTookNoEffect(t *testing.T) {
	root := t.TempDir()
	path := testConfig(t, root, "")
	startServe(t, path, newFakeRegistry(t)).stop()
	r, err := blob.OpenKeyReplacer(filepath.Join(root, "data", "storage"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Replace(context.Background(), filepath.Join(root, "missing", "blob.key"), "local:ops",
		time.Now()); err == nil {
		t.Fatal("a replacement into a missing folder")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	run := startServe(t, path, newFakeRegistry(t))
	wantReplaceEntries(t, run, 0)
	if !strings.Contains(run.stderr.String(), "a key replacement did not take effect") {
		t.Fatalf("the start did not say why:\n%s", run.stderr)
	}
	run.stop()
}

// demoFile is the content of demo 1.0.0 in the fake registry.
const demoFile = "tgz demo 1.0.0"

// wantEncrypted checks that the one blob under root is plain in the encrypted format.
func wantEncrypted(t *testing.T, root string, plain []byte) {
	t.Helper()
	blobs := storedFiles(t, root, "blobs")
	if len(blobs) != 1 {
		t.Fatalf("the storage folder holds %d blobs, want 1", len(blobs))
	}
	for name, b := range blobs {
		if !bytes.HasPrefix(b, []byte("mirror-blob-aead")) || bytes.Contains(b, plain) {
			t.Fatalf("blob %s is not encrypted", name)
		}
		if int64(len(b)) != blob.SealedSize(int64(len(plain))) {
			t.Fatalf("blob %s has %d bytes, want %d", name, len(b), blob.SealedSize(int64(len(plain))))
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
	if code != exitFail || !strings.Contains(stderr, "the key does not belong to the storage folder. Restore blob.key") ||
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
