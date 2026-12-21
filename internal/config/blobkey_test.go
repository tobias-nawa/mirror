// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// keyBytes returns n bytes of the value b, built at run time so no key appears in the source.
func keyBytes(n int, b byte) string { return strings.Repeat(string([]byte{b}), n) }

func TestCheckFilesBlobKey(t *testing.T) {
	cases := []struct {
		name, content string
		keyID         bool
		want          string
	}{
		{"no key, no blobs", "", false, ""},
		{"no key, encrypted blobs", "", true, "m.toml:6:12: database.key_file: blob.key next to the key file does " +
			"not exist, and the storage folder holds blobs encrypted with it. Restore blob.key from the backup, or " +
			"run mirror storage replace-key"},
		{"good key", keyBytes(32, 7), true, ""},
		{"short key", keyBytes(31, 7), false, "blob.key next to the key file: the file does not hold a key of 32 bytes."},
		{"long key", keyBytes(33, 7), false, "the file does not hold a key of 32 bytes."},
		{"zero key", keyBytes(32, 0), false, "blob.key next to the key file: the file holds only zero bytes."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFileSetup(t)
			s := mustLoad(t, f.base())
			if c.content != "" {
				f.write(BlobKeyFileName, c.content, 0o600)
			}
			if c.keyID {
				f.write(filepath.Join("storage", BlobKeyIDFileName), "id", 0o600)
			}
			checkFiles(t, s, true, c.want)
			if err := s.CheckFiles(true); err != nil && strings.Contains(err.Error(), keyBytes(4, 7)) {
				t.Fatal("the finding shows bytes of the key")
			}
		})
	}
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
