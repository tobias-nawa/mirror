// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package fileperm

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestCheckMode(t *testing.T) {
	cases := []struct {
		mode os.FileMode
		ok   bool
	}{
		{0o600, true},
		{0o400, true},
		{0o640, false},
		{0o604, false},
		{0o620, false},
		{0o602, false},
		{0o610, false},
		{0o601, false},
		{0o644, false},
		{0o666, false},
	}
	for _, c := range cases {
		t.Run(c.mode.String(), func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "key")
			if err := os.WriteFile(p, []byte("k"), 0o600); err != nil {
				t.Fatal(err)
			}
			// Chmod, because the umask may clear bits that WriteFile asks for.
			if err := os.Chmod(p, c.mode); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			err = Check(f)
			var pe *Error
			switch {
			case c.ok && err != nil:
				t.Fatalf("Check: %v", err)
			case !c.ok && (!errors.As(err, &pe) || pe.Owner || !errors.Is(err, ErrNotPrivate)):
				t.Fatalf("Check: %v, want a refusal of the mode", err)
			case !c.ok && !strings.Contains(err.Error(), "run chmod 600 on it"):
				t.Errorf("Check: %q, want the advice", err)
			}
		})
	}
}

// ownedInfo is a file of mode 0600 that belongs to uid.
type ownedInfo struct {
	fs.FileInfo
	uid uint32
}

func (o ownedInfo) Mode() fs.FileMode { return 0o600 }
func (o ownedInfo) Sys() any          { return &syscall.Stat_t{Uid: o.uid} }

type noOwnerInfo struct{ fs.FileInfo }

func (noOwnerInfo) Mode() fs.FileMode { return 0o600 }
func (noOwnerInfo) Sys() any          { return nil }

func TestCheckOwner(t *testing.T) {
	euid := os.Geteuid()
	if euid < 0 || euid >= 1<<31 {
		t.Skip("no user id")
	}
	if err := checkInfo(ownedInfo{uid: uint32(euid)}); err != nil {
		t.Errorf("own file: %v", err)
	}
	err := checkInfo(ownedInfo{uid: uint32(euid) + 1})
	var pe *Error
	if !errors.As(err, &pe) || !pe.Owner || !strings.Contains(err.Error(), "belongs to user") {
		t.Errorf("file of another user: %v", err)
	}
	err = checkInfo(noOwnerInfo{})
	if err == nil || errors.Is(err, ErrNotPrivate) || !strings.Contains(err.Error(), "cannot read the owner") {
		t.Errorf("file without an owner: %v", err)
	}
}

func TestCheckClosedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	f, err := Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	err = Check(f)
	if err == nil || errors.Is(err, ErrNotPrivate) || strings.Contains(err.Error(), p) {
		t.Errorf("Check of a closed file: %v, want an error without the path", err)
	}
}

func TestCreate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	f, err := Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := Check(f); err != nil {
		t.Errorf("Check of a new file: %v", err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode %04o, want 0600", perm)
	}
	if _, err := Create(p); !errors.Is(err, fs.ErrExist) {
		t.Errorf("Create of an existing file: %v, want fs.ErrExist", err)
	}
}

func checkDir(t *testing.T, path string) error {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return CheckDir(f)
}

func TestMkdir(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "data")
	if err := Mkdir(dir); err != nil {
		t.Fatal(err)
	}
	if err := checkDir(t, dir); err != nil {
		t.Errorf("Check of a new folder: %v", err)
	}
	if err := Mkdir(dir); !errors.Is(err, fs.ErrExist) {
		t.Errorf("Mkdir of an existing folder: %v, want fs.ErrExist", err)
	}
	if err := Mkdir(filepath.Join(base, "missing", "data")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Mkdir in a missing folder: %v, want fs.ErrNotExist", err)
	}
	if err := os.Symlink(filepath.Join(base, "target"), filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if err := Mkdir(filepath.Join(base, "link")); !errors.Is(err, fs.ErrExist) {
		t.Errorf("Mkdir at a dangling link: %v, want fs.ErrExist", err)
	}
	if _, err := os.Lstat(filepath.Join(base, "target")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Mkdir made the target of the link: %v", err)
	}
}

func TestMkdirAll(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "a", "b", "c")
	if err := MkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(base, "a"), filepath.Join(base, "a", "b"), dir} {
		if err := checkDir(t, p); err != nil {
			t.Errorf("Check of %s: %v", p, err)
		}
	}
	if err := MkdirAll(dir); err != nil {
		t.Errorf("MkdirAll of an existing folder: %v", err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAll(filepath.Join(file, "sub")); err == nil {
		t.Error("MkdirAll below a file succeeded")
	}
}

func TestCheckFolderAdvice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := Mkdir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	err := checkDir(t, dir)
	if !errors.Is(err, ErrNotPrivate) || !strings.Contains(err.Error(), "run chmod 700 on it") {
		t.Errorf("Check of a folder with mode 0750: %v, want the advice for a folder", err)
	}
}
