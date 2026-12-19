// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package fileperm

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func userSID(t *testing.T) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String()
}

// setDACL gives path the protected access list of the SDDL text; "" sets a NULL DACL.
func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	var dacl *windows.ACL
	if sddl != "" {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		if dacl, _, err = sd.DACL(); err != nil {
			t.Fatal(err)
		}
	}
	err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		t.Fatal(err)
	}
}

// sddlOf returns the owner and the access list of path as SDDL text, for the log of the test.
func sddlOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// handleDACL returns the access list as Check reads it, from an open handle, for the message of a failed test.
func handleDACL(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err.Error()
	}
	return sd.String()
}

func checkPath(t *testing.T, path string) error {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return Check(f)
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckDACL(t *testing.T) {
	user := userSID(t)
	cases := []struct {
		name, sddl string
		ok         bool
	}{
		{"user, SYSTEM, and Administrators", "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user + ")", true},
		{"user only", "D:P(A;;FA;;;" + user + ")", true},
		{"user reads only", "D:P(A;;FR;;;" + user + ")", true},
		{"deny for Guests", "D:P(D;;FA;;;BG)(A;;FA;;;" + user + ")", true},
		{"Everyone may synchronize", "D:P(A;;FA;;;" + user + ")(A;;0x100000;;;WD)", true},
		{"Everyone reads", "D:P(A;;FA;;;" + user + ")(A;;FR;;;WD)", false},
		{"Users read and execute", "D:P(A;;FA;;;" + user + ")(A;;0x1200a9;;;BU)", false},
		{"Authenticated Users write", "D:P(A;;FA;;;" + user + ")(A;;FW;;;AU)", false},
		{"Users read attributes", "D:P(A;;FA;;;" + user + ")(A;;0x80;;;BU)", false},
		{"NULL DACL", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "key")
			writeFile(t, p)
			setDACL(t, p, c.sddl)
			t.Logf("SDDL: %s", sddlOf(t, p))
			err := checkPath(t, p)
			var pe *Error
			switch {
			case c.ok && err != nil:
				t.Fatalf("Check: %v", err)
			case !c.ok && (!errors.As(err, &pe) || pe.Owner || !errors.Is(err, ErrNotPrivate)):
				t.Fatalf("Check: %v, want a refusal of the access list", err)
			case !c.ok && strings.Contains(err.Error(), p):
				t.Errorf("Check: %q shows the path", err)
			}
		})
	}
}

// TestCheckInherited gives a folder an access list that lets the group Users read, as the root of a drive does. A
// file written into it inherits that entry and is refused; a file from Create is not.
func TestCheckInherited(t *testing.T) {
	user := userSID(t)
	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	setDACL(t, dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+user+")(A;OICI;0x1200a9;;;BU)")
	inherited := filepath.Join(dir, "inherited.key")
	writeFile(t, inherited)
	t.Logf("SDDL of a written file: %s", sddlOf(t, inherited))
	if err := checkPath(t, inherited); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("Check of a file that inherits read for Users: %v, want a refusal", err)
	}
	created := filepath.Join(dir, "created.key")
	mustCreate(t, created)
	got := sddlOf(t, created)
	t.Logf("SDDL of a created file: %s", got)
	if err := checkPath(t, created); err != nil {
		t.Errorf("Check of a created file: %v", err)
	}
	if strings.Contains(got, "BU)") || strings.Contains(got, ";ID;") {
		t.Errorf("a created file inherits from its folder: %s", got)
	}
}

// TestCheckTempDir checks a file with the access list that the temp folder of the test gives it. On a usual Windows,
// and on the CI runner, the folder is in the profile of the user and gives access to the user, SYSTEM, and
// Administrators only, so the test fails when the list names any other account, and Check must accept the file.
func TestCheckTempDir(t *testing.T) {
	user := userSID(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "default.key")
	writeFile(t, p)
	text := sddlOf(t, p)
	t.Logf("SDDL of a file in the temp folder: %s", text)
	entries, err := parseDACL(text)
	if err != nil {
		t.Fatalf("parseDACL: %v", err)
	}
	for _, e := range entries {
		// The account of the CI runner is the built-in Administrator, which SDDL names "LA", not by its SID.
		sid, err := windows.StringToSid(e.sid)
		if err != nil {
			t.Fatalf("StringToSid(%q): %v", e.sid, err)
		}
		if e.typ != "D" && e.sid != "SY" && e.sid != "BA" && sid.String() != user {
			t.Errorf("the temp folder gives %s (%s) an entry of type %s", e.sid, sid, e.typ)
		}
	}
	if err := checkPath(t, p); err != nil {
		t.Errorf("Check of a file in the temp folder: %v; DACL read from the handle: %s", err, handleDACL(t, p))
	}
	created := filepath.Join(dir, "created.key")
	mustCreate(t, created)
	if err := checkPath(t, created); err != nil {
		t.Errorf("Check of a created file in the temp folder: %v", err)
	}
}

// TestCreateDanglingLink puts a link to a missing file at the path. Create must refuse it and must not create the
// target, which could be in a folder of another account.
func TestCreateDanglingLink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.key")
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("cannot create a symbolic link:", err)
	}
	if f, err := Create(link); err == nil {
		f.Close()
		t.Fatal("Create through a dangling link succeeded")
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Create made the target of the link: %v", err)
	}
}

func mustCreate(t *testing.T, path string) {
	t.Helper()
	f, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("k"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateErrors(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "key")
	mustCreate(t, p)
	if _, err := Create(p); !errors.Is(err, fs.ErrExist) {
		t.Errorf("Create of an existing file: %v, want fs.ErrExist", err)
	}
	if _, err := Create(filepath.Join(dir, "missing", "key")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Create in a missing folder: %v, want fs.ErrNotExist", err)
	}
	if _, err := Create("a\x00b"); err == nil {
		t.Error("Create of a name with a NUL byte succeeded")
	}
}
