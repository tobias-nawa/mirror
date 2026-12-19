// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package blob

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

func userSID(t *testing.T) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String()
}

// openDACL is an access list that also lets the group Users read; with inherit set, every entry is inherited by the
// files and folders below.
func openDACL(t *testing.T, inherit bool) string {
	t.Helper()
	flags := ""
	if inherit {
		flags = "OICI"
	}
	return "D:P(A;" + flags + ";FA;;;SY)(A;" + flags + ";FA;;;BA)(A;" + flags + ";FA;;;" + userSID(t) + ")(A;" +
		flags + ";FR;;;BU)"
}

// setDACL gives path the protected access list of the SDDL text.
func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func sddlOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// wantPrivate fails the test when path names the group Users or fileperm refuses it.
func wantPrivate(t *testing.T, path string) {
	t.Helper()
	text := sddlOf(t, path)
	if strings.Contains(text, ";BU)") {
		t.Errorf("%s inherits the entry for Users: %s", filepath.Base(path), text)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := fileperm.Check(f); err != nil {
		t.Errorf("Check of %s: %v; SDDL %s", filepath.Base(path), err, text)
	}
}

// TestOpenRefusesOpenACL gives one entry of the layout an access list that lets Users read. Open must refuse it.
func TestOpenRefusesOpenACL(t *testing.T) {
	for _, name := range []string{".", markerName, "blobs", dirBlobs, dirTmp, dirQuarantine} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "storage")
			openClose(t, dir)
			setDACL(t, filepath.Join(dir, name), openDACL(t, name != markerName))
			s, err := Open(dir)
			if !errors.Is(err, ErrPermissions) {
				if s != nil {
					_ = s.Close()
				}
				t.Fatalf("Open with Users on %s: %v, want ErrPermissions", name, err)
			}
		})
	}
}

// TestStorageFolderPrivate creates the storage folder in a folder that lets Users read everything below it. The
// storage folder, its layout, a temp file, and a stored blob must not inherit that entry.
func TestStorageFolderPrivate(t *testing.T) {
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	setDACL(t, shared, openDACL(t, true))
	dir := filepath.Join(shared, "storage")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	for _, name := range append([]string{"."}, layoutDirs...) {
		wantPrivate(t, filepath.Join(dir, name))
	}
	tmp, err := s.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	wantPrivate(t, filepath.Join(dir, dirTmp, tmp.name))
	if err := tmp.Discard(); err != nil {
		t.Fatal(err)
	}
	d := mustWrite(t, s, []byte("private"))
	wantPrivate(t, diskPath(dir, AreaBlobs, d))
	wantPrivate(t, filepath.Dir(diskPath(dir, AreaBlobs, d)))
}

// TestCreateTempRefusesOpenACL changes the access list of tmp/ after Open. A temp file would inherit the entry for
// Users, so CreateTemp must refuse it and leave no file behind.
func TestCreateTempRefusesOpenACL(t *testing.T) {
	s, dir := newStore(t)
	setDACL(t, filepath.Join(dir, dirTmp), openDACL(t, true))
	if tmp, err := s.CreateTemp(); !errors.Is(err, ErrPermissions) {
		if tmp != nil {
			_ = tmp.Discard()
		}
		t.Fatalf("CreateTemp in an open tmp/: %v, want ErrPermissions", err)
	}
	if names := tmpEntries(t, dir); len(names) != 0 {
		t.Errorf("tmp/ holds %v after a refused CreateTemp", names)
	}
}

// TestBlobOpenACLRefused gives a stored blob an entry for Users. A read of it must be refused.
func TestBlobOpenACLRefused(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("acl"))
	setDACL(t, diskPath(dir, AreaBlobs, d), openDACL(t, false))
	if _, err := readAll(t, s, d); !errors.Is(err, ErrPermissions) {
		t.Fatalf("Open of a blob that Users may read: %v; want ErrPermissions", err)
	}
}

// TestShardOpenACLRefused lets Users read a shard folder, but not the files in it. A read of a blob in it must be
// refused at the folder.
func TestShardOpenACLRefused(t *testing.T) {
	s, dir := newStore(t)
	d := mustWrite(t, s, []byte("shard"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	user := userSID(t)
	setDACL(t, filepath.Dir(diskPath(dir, AreaBlobs, d)),
		"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+user+")(A;;FR;;;BU)")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if _, err := readAll(t, s, d); !errors.Is(err, ErrPermissions) {
		t.Fatalf("Open of a blob in a shard that Users may read: %v; want ErrPermissions", err)
	}
}

// TestStorageFolderWithoutInheritance gives the storage folder private entries that only folders inherit. A file
// created in it would get the default access list of the process, so Open must refuse it. The folders below keep
// their entries, so the cleanup of the test can remove them.
func TestStorageFolderWithoutInheritance(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "storage")
	openClose(t, dir)
	setDACL(t, dir, "D:P(A;CI;FA;;;SY)(A;CI;FA;;;BA)(A;CI;FA;;;"+userSID(t)+")")
	s, err := Open(dir)
	if !errors.Is(err, ErrPermissions) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("Open of a storage folder without inheritance: %v, want ErrPermissions", err)
	}
}
