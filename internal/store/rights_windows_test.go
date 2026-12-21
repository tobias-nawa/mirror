// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// TestKeyFileOpenToEveryone gives the key file an entry that lets Everyone read it. Open must refuse it before it
// creates the database file.
func TestKeyFileOpenToEveryone(t *testing.T) {
	t.Parallel()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := tempDir(t)
	keyFile := writeKey(t, dir, "database.key")
	setDACL(t, keyFile, "D:P(A;;FA;;;"+user.User.Sid.String()+")(A;;FR;;;WD)")
	db := filepath.Join(dir, "mirror.db")
	_, err = Open(db, keyFile, testOptions)
	if !errors.Is(err, ErrFileRights) || !strings.Contains(err.Error(), "key file database.key") {
		t.Fatalf("Open: %v, want ErrFileRights for the key file", err)
	}
	if strings.Contains(err.Error(), dir) {
		t.Errorf("the error %q shows the folder", err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Errorf("a database file was created: %v", err)
	}
}

// TestDataFolderPrivate opens a database in a new folder inside a folder that lets Users read everything below it.
// The new folder must not inherit that entry, and a file that SQLite creates in it without a security descriptor,
// such as the journal file, inherits only private entries.
func TestDataFolderPrivate(t *testing.T) {
	t.Parallel()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(tempDir(t), "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	setDACL(t, shared, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+
		user.User.Sid.String()+")(A;OICI;FR;;;BU)")
	keyFile := writeKey(t, tempDir(t), "database.key")
	data := filepath.Join(shared, "mirror-data")
	db := filepath.Join(data, "mirror.db")
	mustClose(t, mustOpen(t, db, keyFile))
	journal := filepath.Join(data, "mirror.db-journal")
	if err := os.WriteFile(journal, []byte("j"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{data, db, journal} {
		got, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		if text := got.String(); strings.Contains(text, ";BU)") {
			t.Errorf("%s inherits the entry for Users: %s", filepath.Base(p), text)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		err = fileperm.Check(f)
		_ = f.Close()
		if err != nil {
			t.Errorf("Check of %s: %v", filepath.Base(p), err)
		}
	}
}

// TestDataFolderOpenToUsers opens a database in an existing folder that lets Users read. Open must refuse it before
// it creates the database file.
func TestDataFolderOpenToUsers(t *testing.T) {
	t.Parallel()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	base := tempDir(t)
	keyFile := writeKey(t, base, "database.key")
	data := filepath.Join(base, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	setDACL(t, data, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+
		user.User.Sid.String()+")(A;OICI;FR;;;BU)")
	db := filepath.Join(data, "mirror.db")
	_, err = Open(db, keyFile, testOptions)
	if !errors.Is(err, ErrFileRights) || !strings.Contains(err.Error(), "folder "+data+" of database file mirror.db") {
		t.Fatalf("Open in a folder that Users may read: %v, want ErrFileRights", err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Errorf("a database file was created: %v", err)
	}
}

// TestDataFolderWithoutInheritance gives the folder of the database private entries that new files do not inherit.
// A journal file would get the default access list of the process, so Open must refuse the folder.
func TestDataFolderWithoutInheritance(t *testing.T) {
	t.Parallel()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	base := tempDir(t)
	keyFile := writeKey(t, base, "database.key")
	data := filepath.Join(base, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	setDACL(t, data, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+user.User.Sid.String()+")")
	_, err = Open(filepath.Join(data, "mirror.db"), keyFile, testOptions)
	if !errors.Is(err, ErrFileRights) || !strings.Contains(err.Error(), "do not inherit") {
		t.Fatalf("Open in a folder without inheritance: %v, want ErrFileRights", err)
	}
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
