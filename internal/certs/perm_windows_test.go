// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package certs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// openDACL is an access list that also lets the group Users read; with inherit set, the files and folders below
// inherit every entry.
func openDACL(t *testing.T, inherit bool) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	flags := ""
	if inherit {
		flags = "OICI"
	}
	sid := user.User.Sid.String()
	return "D:P(A;" + flags + ";FA;;;SY)(A;" + flags + ";FA;;;BA)(A;" + flags + ";FA;;;" + sid + ")(A;" + flags +
		";FR;;;BU)"
}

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

// TestCAFolderPrivate creates the CA in a folder that lets Users read everything below it. The CA folder and the
// key must not inherit that entry.
func TestCAFolderPrivate(t *testing.T) {
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	setDACL(t, shared, openDACL(t, true))
	dir := filepath.Join(shared, "mirror-data", "ca")
	if _, err := LoadOrCreate(dir, defaultNames, Options{Now: newClock().now}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Dir(dir), dir, filepath.Join(dir, keyFileName)} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		if text := sd.String(); strings.Contains(text, ";BU)") {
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

func TestOpenACLRefused(t *testing.T) {
	cases := []struct {
		name, file, want string
	}{
		{"key readable by Users", keyFileName, "certs: ca.key: the access list gives"},
		{"folder readable by Users", ".", "certs: CA folder: the access list gives"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, dir, clock := newTestCA(t)
			setDACL(t, filepath.Join(dir, c.file), openDACL(t, c.file == "."))
			_, err := LoadOrCreate(dir, defaultNames, Options{Now: clock.now})
			wantErr(t, err, c.want)
		})
	}
}

// TestCertificateNotChecked lets Users read the certificate, which is public. Load must accept it.
func TestCertificateNotChecked(t *testing.T) {
	_, dir, clock := newTestCA(t)
	setDACL(t, filepath.Join(dir, certFileName), openDACL(t, false))
	if _, err := Load(dir, Options{Now: clock.now}); err != nil {
		t.Fatal(err)
	}
}
