// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package certs

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestFileModes(t *testing.T) {
	_, dir, _ := newTestCA(t)
	for name, want := range map[string]fs.FileMode{keyFileName: 0o600, certFileName: 0o644, ".": 0o700} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s: mode %04o, want %04o", name, got, want)
		}
	}
}

func TestWrongModes(t *testing.T) {
	cases := []struct {
		name string
		file string
		mode fs.FileMode
		want string
	}{
		{"key readable by group", keyFileName, 0o640, "ca.key: mode 0640 gives rights to group or others"},
		{"key readable by others", keyFileName, 0o604, "ca.key: mode 0604"},
		{"key writable by group", keyFileName, 0o620, "ca.key: mode 0620"},
		{"key open to all", keyFileName, 0o666, "set the mode to 0600"},
		{"folder readable by others", ".", 0o755, "CA folder: mode 0755 gives rights to group or others"},
		{"folder writable by group", ".", 0o770, "set the mode to 0700"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, dir, clock := newTestCA(t)
			if err := os.Chmod(filepath.Join(dir, c.file), c.mode); err != nil {
				t.Fatal(err)
			}
			_, err := LoadOrCreate(dir, Options{Now: clock.now})
			wantErr(t, err, c.want)
		})
	}
}

func TestModesThatPass(t *testing.T) {
	_, dir, clock := newTestCA(t)
	// Owner-only bits and a certificate that everyone may read are fine: the certificate is public.
	for file, mode := range map[string]fs.FileMode{keyFileName: 0o400, certFileName: 0o444} {
		if err := os.Chmod(filepath.Join(dir, file), mode); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Load(dir, Options{Now: clock.now}); err != nil {
		t.Fatal(err)
	}
}

func TestLinksAreRefused(t *testing.T) {
	_, dir, clock := newTestCA(t)
	keyPath := filepath.Join(dir, keyFileName)
	moved := filepath.Join(dir, "elsewhere.key")
	if err := os.Rename(keyPath, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, keyPath); err != nil {
		t.Fatal(err)
	}
	_, err := Load(dir, Options{Now: clock.now})
	wantErr(t, err, "ca.key: not a regular file")

	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	_, err = Load(link, Options{Now: clock.now})
	wantErr(t, err, "the CA folder is not a folder")
}

// fakeInfo is a FileInfo with a chosen owner.
type fakeInfo struct {
	fs.FileInfo
	sys any
}

func (f fakeInfo) Sys() any { return f.sys }

func TestOwner(t *testing.T) {
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other := uint32(os.Geteuid() + 1)
	wantErr(t, checkOwner("ca.key", fakeInfo{info, &syscall.Stat_t{Uid: other}}), "ca.key: owned by user id")
	wantErr(t, checkOwner("ca.key", fakeInfo{info, nil}), "cannot read the owner")
	if err := checkOwner("ca.key", info); err != nil {
		t.Errorf("own file: %v", err)
	}
}

func TestCreateInReadOnlyFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a folder without write permission")
	}
	dir := filepath.Join(t.TempDir(), "ca")
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	_, err := LoadOrCreate(dir, Options{Now: func() time.Time { return start }})
	wantErr(t, err, "certs: ca.key: permission denied")
}

func TestWriteAtomicFailures(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The target is a folder that is not empty, so the rename fails, and the temporary file must be gone.
	if err := os.MkdirAll(filepath.Join(dir, keyFileName, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	wantErr(t, writeAtomic(dir, keyFileName, []byte("x"), 0o600), "certs: ca.key: ")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("the folder has %d entries after a failed write, want 1", len(entries))
	}
	if err := syncDir(filepath.Join(dir, "missing")); err == nil {
		t.Error("syncDir of a missing folder: no error")
	}
}
