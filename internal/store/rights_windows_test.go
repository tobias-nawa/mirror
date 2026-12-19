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
)

// TestKeyFileOpenToEveryone gives the key file an entry that lets Everyone read it. Open must refuse it before it
// creates the database file.
func TestKeyFileOpenToEveryone(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyFile := writeKey(t, dir, "database.key")
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	err = windows.SetNamedSecurityInfo(keyFile, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		t.Fatal(err)
	}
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
