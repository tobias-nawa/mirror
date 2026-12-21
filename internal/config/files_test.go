// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// lit writes a path as a TOML literal string, so a Windows path needs no escapes.
func lit(p string) string { return "'" + p + "'" }

// fileSetup is a folder with the files of one case.
type fileSetup struct {
	t   *testing.T
	dir string
}

func newFileSetup(t *testing.T) fileSetup { return fileSetup{t: t, dir: t.TempDir()} }

func (f fileSetup) path(name string) string { return filepath.Join(f.dir, name) }

func (f fileSetup) write(name, content string, mode os.FileMode) string {
	f.t.Helper()
	p := f.path(name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		f.t.Fatal(err)
	}
	// A file from fileperm.Create is private on every system: on Windows it gets an access list for the user,
	// SYSTEM, and Administrators only, whatever the temp folder gives. Chmod sets the mode of the case.
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		f.t.Fatal(err)
	}
	w, err := fileperm.Create(p)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := w.WriteString(content); err != nil {
		f.t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// base is a file whose start settings point into the folder of the case.
func (f fileSetup) base() string {
	return "[storage]\ndir = " + lit(f.path("storage")) + "\n[database]\npath = " + lit(f.path("mirror.db")) +
		"\nkey_file = " + lit(f.path("database.key")) + "\n[tls]\nca_dir = " + lit(f.path("ca")) + "\n"
}

func checkFiles(t *testing.T, s *Settings, readSecrets bool, want string) {
	t.Helper()
	err := s.CheckFiles(readSecrets)
	switch {
	case want == "" && err != nil:
		t.Errorf("CheckFiles: %v", err)
	case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
		t.Errorf("CheckFiles: %v, want a finding %q", err, want)
	}
}

func TestCheckFilesDatabaseAndCA(t *testing.T) {
	f := newFileSetup(t)
	s := mustLoad(t, f.base())
	checkFiles(t, s, true, "")
	f.write("mirror.db", "x", 0o600)
	checkFiles(t, s, true, "m.toml:6:12: database.key_file: the database exists and the key file does not.")
	f.write("database.key", "k", 0o600)
	checkFiles(t, s, true, "")
	f.write("ca/ca.crt", "c", 0o644)
	checkFiles(t, s, true, "m.toml:8:10: tls.ca_dir: the folder holds one of ca.crt and ca.key without the other.")
	f.write("ca/ca.key", "k", 0o600)
	checkFiles(t, s, true, "")
	if err := os.Remove(f.path("database.key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.path("database.key"), 0o700); err != nil {
		t.Fatal(err)
	}
	checkFiles(t, s, true, "database.key_file: the path is not a regular file.")
}

func TestCheckFilesPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the mode bits do not say who can read a file on Windows; the fileperm tests check the access list")
	}
	f := newFileSetup(t)
	s := mustLoad(t, f.base())
	f.write("database.key", "k", 0o640)
	checkFiles(t, s, true, "database.key_file: the group or others have access to the file. Run chmod 600 on it.")
	f.write("database.key", "k", 0o600)
	f.write("ca/ca.crt", "c", 0o644)
	f.write("ca/ca.key", "k", 0o604)
	checkFiles(t, s, true, "tls.ca_dir: the group or others have access")
	f.write("ca/ca.key", "k", 0o600)
	f.write("secret", "s", 0o644)
	s = mustLoad(t, oidcFile(f, "file:"+f.path("secret")))
	checkFiles(t, s, true, "oidc.client_secret: the group or others have access")
	checkFiles(t, s, false, "")
}

// oidcFile is a valid file with OIDC login and the client secret ref.
func oidcFile(f fileSetup, ref string) string {
	return f.base() + "[user]\npublic_url = \"https://a\"\n[admin]\npublic_url = \"https://b\"\n" +
		"[oidc]\nissuer = \"https://login.example.com/\"\nclient_id = \"mirror\"\nclient_secret = " + lit(ref) +
		"\n[oidc.role_map]\nadmins = \"admin\"\n"
}

func TestCheckFilesTLSAndCAFiles(t *testing.T) {
	f := newFileSetup(t)
	s := mustLoad(t, f.base()+"[user]\ntls = \"certificate\"\ntls_cert_file = "+lit(f.path("user.crt"))+
		"\ntls_key_file = "+lit(f.path("user.key"))+"\n"+privateMirror+"upstream_ca_file = "+lit(f.path("ca.pem"))+"\n")
	checkFiles(t, s, true, "m.toml:11:17: user.tls_cert_file: the file does not exist. Check the path.")
	err := s.CheckFiles(true)
	for _, want := range []string{"user.tls_key_file: the file does not exist", "mirrors.p.upstream_ca_file: the file"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("CheckFiles: %v, want %q", err, want)
		}
	}
	if strings.Contains(err.Error(), f.dir) {
		t.Errorf("a finding repeats a path: %v", err)
	}
	f.write("user.crt", "c", 0o644)
	f.write("user.key", "k", 0o600)
	f.write("ca.pem", "c", 0o644)
	checkFiles(t, s, true, "")

	s = mustLoad(t, oidcFile(f, "env:X")[:len(oidcFile(f, "env:X"))-len("[oidc.role_map]\nadmins = \"admin\"\n")]+
		"private_host = \"login.example.com\"\nprivate_host_reason = \"internal\"\nprivate_host_owner = \"bob\"\n"+
		"ca_file = "+lit(f.path("oidc.pem"))+"\n[oidc.role_map]\na = \"admin\"\n")
	t.Setenv("X", "set")
	checkFiles(t, s, true, "oidc.ca_file: the file does not exist.")
}

func TestCheckFilesSecrets(t *testing.T) {
	f := newFileSetup(t)
	t.Setenv("MIRROR_TEST_SECRET", "")
	for _, c := range []struct {
		name, ref, content, want string
	}{
		{"env unset", "env:MIRROR_TEST_UNSET_X", "", "oidc.client_secret: the environment variable " +
			"MIRROR_TEST_UNSET_X is not set or is empty."},
		{"env empty", "env:MIRROR_TEST_SECRET", "", "is not set or is empty."},
		{"file missing", "file:" + f.path("missing"), "", "oidc.client_secret: the file does not exist."},
		{"file empty", "file:" + f.path("empty"), "", "oidc.client_secret: the file is empty."},
		{"file with a line break only", "file:" + f.path("newline"), "\n", "the file is empty."},
		{"file with CRLF only", "file:" + f.path("crlf"), "\r\n", "the file is empty."},
		{"file too large", "file:" + f.path("large"), strings.Repeat("x", maxSecretSize+1), "larger than 64 KiB"},
		{"file", "file:" + f.path("ok"), "s3cret\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.name != "file missing" && strings.HasPrefix(c.ref, "file:") {
				f.write(strings.TrimPrefix(c.ref, "file:"+f.dir+string(filepath.Separator)), c.content, 0o600)
			}
			s := mustLoad(t, oidcFile(f, c.ref))
			checkFiles(t, s, true, c.want)
			checkFiles(t, s, false, "")
			if err := s.CheckFiles(true); err != nil && strings.Contains(err.Error(), "s3cret") {
				t.Errorf("a finding repeats the secret: %v", err)
			}
		})
	}
	t.Setenv("MIRROR_TEST_SECRET", "value")
	s := mustLoad(t, f.base()+npmMirror)
	s.Mirrors["m"].UpstreamSecret = SecretRef{Kind: "env", Target: "MIRROR_TEST_UNSET_X"}
	checkFiles(t, s, true, "mirrors.m.upstream_secret: the environment variable MIRROR_TEST_UNSET_X is not set")
	s.Mirrors["m"].UpstreamSecret = SecretRef{Kind: "env", Target: "MIRROR_TEST_SECRET"}
	checkFiles(t, s, true, "")
}

func TestReason(t *testing.T) {
	_, err := os.Stat(filepath.Join(t.TempDir(), "missing"))
	if got := reason(err); strings.Contains(got, "missing") || got == "" {
		t.Errorf("reason = %q", got)
	}
	if got := reason(os.ErrClosed); got != "unknown error" {
		t.Errorf("reason = %q", got)
	}
}

// TestPathRulesResolveLinks puts the database into the storage folder through a symbolic link.
func TestPathRulesResolveLinks(t *testing.T) {
	f := newFileSetup(t)
	if err := os.Mkdir(f.path("storage"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.path("storage"), f.path("alias")); err != nil {
		t.Skip("cannot create a symbolic link:", err)
	}
	in := "[storage]\ndir = " + lit(f.path("storage")) + "\n[database]\npath = " +
		lit(filepath.Join(f.path("alias"), "mirror.db")) + "\n"
	_, err := Load("m.toml", []byte("version = 1\n"+in))
	if err == nil || !strings.Contains(err.Error(), "m.toml:5:8: database.path is inside the storage folder") {
		t.Errorf("Load: %v", err)
	}
}

// TestPrivateMode maps each result of fileperm.Check to its finding: on Linux and macOS the tests above make the
// refusals, and on Windows the tests of fileperm do.
func TestPrivateMode(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"private", nil, ""},
		{"open to others", fmt.Errorf("x: %w", &fileperm.Error{}), msgOpen},
		{"another owner", &fileperm.Error{Owner: true}, msgOwner},
		{"unreadable", errors.New("cannot read the owner of the file"), msgUnchecked},
	}
	for _, c := range cases {
		if got := privateMode(c.err); got != c.want {
			t.Errorf("%s: privateMode = %q, want %q", c.name, got, c.want)
		}
	}
}

// keyBytes returns n bytes of the value b, built at run time so no key appears in the source.
func keyBytes(n int, b byte) string { return strings.Repeat(string([]byte{b}), n) }

func TestCheckFilesBlobKey(t *testing.T) {
	cases := []struct {
		name, content string
		keyID         string
		want          string
	}{
		{"no key, no blobs", "", "", ""},
		{"no key, encrypted blobs", "", idOf(keyBytes(32, 7)), "m.toml:6:12: database.key_file: blob.key next to the key file does " +
			"not exist, and the storage folder holds blobs encrypted with it. Restore blob.key from the backup, or " +
			"run mirror storage replace-key"},
		{"good key", keyBytes(32, 7), idOf(keyBytes(32, 7)), ""},
		{"good key, no key id yet", keyBytes(32, 7), "", ""},
		{"another key", keyBytes(32, 8), idOf(keyBytes(32, 7)), "blob.key next to the key file: the key does not " +
			"belong to the storage folder. Restore blob.key"},
		{"short key id", keyBytes(32, 7), "id", "blob-key-id in the storage folder does not hold 32 bytes."},
		{"long key id", keyBytes(32, 7), keyBytes(33, 1), "cannot read blob-key-id in the storage folder"},
		{"short key", keyBytes(31, 7), "", "blob.key next to the key file: the file does not hold a key of 32 bytes."},
		{"long key", keyBytes(33, 7), "", "the file does not hold a key of 32 bytes."},
		{"zero key", keyBytes(32, 0), "", "blob.key next to the key file: the file holds only zero bytes."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFileSetup(t)
			s := mustLoad(t, f.base())
			if c.content != "" {
				f.write(BlobKeyFileName, c.content, 0o600)
			}
			if c.keyID != "" {
				f.write(filepath.Join("storage", BlobKeyIDFileName), c.keyID, 0o600)
			}
			checkFiles(t, s, true, c.want)
			if err := s.CheckFiles(true); err != nil && strings.Contains(err.Error(), keyBytes(4, 7)) {
				t.Fatal("the finding shows bytes of the key")
			}
		})
	}
}

// idOf is the key id of key, as blob writes it.
func idOf(key string) string {
	id, err := hkdf.Key(sha256.New, []byte(key), nil, blobKeyIDInfo, sha256.Size)
	if err != nil {
		panic(err)
	}
	return string(id)
}

func TestCheckFilesBlobKeyNotAFile(t *testing.T) {
	f := newFileSetup(t)
	s := mustLoad(t, f.base())
	if err := os.Mkdir(f.path(BlobKeyFileName), 0o700); err != nil {
		t.Fatal(err)
	}
	checkFiles(t, s, true, "blob.key next to the key file: the path is not a regular file.")
}

func TestCheckFilesBlobKeyLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a symbolic link needs a privilege on Windows")
	}
	f := newFileSetup(t)
	s := mustLoad(t, f.base())
	target := f.write("elsewhere", keyBytes(32, 7), 0o600)
	if err := os.Symlink(target, f.path(BlobKeyFileName)); err != nil {
		t.Fatal(err)
	}
	checkFiles(t, s, true, "blob.key next to the key file is a link.")
}

func TestCheckFilesBlobKeyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the mode bits do not say who can read a file on Windows; the fileperm tests check the access list")
	}
	f := newFileSetup(t)
	s := mustLoad(t, f.base())
	f.write(BlobKeyFileName, keyBytes(32, 7), 0o640)
	checkFiles(t, s, true, "blob.key next to the key file: the group or others have access to the file.")
}

func TestBlobKeyFile(t *testing.T) {
	f := newFileSetup(t)
	s := mustLoad(t, f.base())
	if got, want := s.BlobKeyFile(), f.path(BlobKeyFileName); got != want {
		t.Fatalf("BlobKeyFile = %q, want %q", got, want)
	}
}

// TestCheckFilesBlobKeyBelowFile names a key file below a regular file. The finding is left to the start, which
// names the part of the path that is a file.
func TestCheckFilesBlobKeyBelowFile(t *testing.T) {
	f := newFileSetup(t)
	f.write("file", "x", 0o600)
	s := mustLoad(t, "[storage]\ndir = "+lit(f.path("storage"))+"\n[database]\npath = "+lit(f.path("mirror.db"))+
		"\nkey_file = "+lit(f.path(filepath.Join("file", "database.key")))+"\n")
	c := &fileChecker{s: s}
	c.blobKey()
	if len(c.errs) != 0 {
		t.Fatalf("blobKey: %v", c.errs)
	}
}

func TestReadSecret(t *testing.T) {
	f := newFileSetup(t)
	value := keyBytes(12, 'a')
	file := f.write("secret", value+"\r\n", 0o600)
	empty := f.write("empty", "\n", 0o600)
	t.Setenv("MIRROR_TEST_SECRET", value)
	t.Setenv("MIRROR_TEST_EMPTY", "")
	cases := []struct {
		name string
		ref  SecretRef
		want string
	}{
		{"file", SecretRef{Kind: "file", Target: file}, ""},
		{"env", SecretRef{Kind: "env", Target: "MIRROR_TEST_SECRET"}, ""},
		{"empty file", SecretRef{Kind: "file", Target: empty}, "empty: the file is empty"},
		{"missing file", SecretRef{Kind: "file", Target: f.path("missing")}, "missing: the file does not exist"},
		{"empty env", SecretRef{Kind: "env", Target: "MIRROR_TEST_EMPTY"}, "MIRROR_TEST_EMPTY is not set or is empty"},
		{"none", SecretRef{}, "no secret is named"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ReadSecret(c.ref)
			switch {
			case c.want == "" && (err != nil || string(got) != value):
				t.Fatalf("ReadSecret: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("ReadSecret: %v, want %q", err, c.want)
			case err != nil && strings.Contains(err.Error(), f.dir):
				t.Fatalf("the error names the folder: %v", err)
			}
		})
	}
	big := f.write("big", keyBytes(maxSecretSize+1, 'a'), 0o600)
	if _, err := ReadSecret(SecretRef{Kind: "file", Target: big}); err == nil {
		t.Fatal("ReadSecret read a file over the limit")
	}
}
