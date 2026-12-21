// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// privateACL gives full control to SYSTEM and Administrators only; the test account reaches the objects as an
// elevated member of Administrators.
var privateACL = &ACL{Owner: accountAdmins, Full: []string{accountSystem, accountAdmins}, Inherit: true}

// keySDDL is the descriptor of a key that CreateKey wrote with the list of SYSTEM and Administrators.
var keySDDL = regexp.MustCompile(`^O:BAD:P(AI)?\(A;;FA;;;SY\)\(A;;FA;;;BA\)$`)

func needElevation(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("setting Administrators as the owner needs an elevated token")
	}
}

func sddlOf(t *testing.T, p string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

func TestWindowsHostSteps(t *testing.T) {
	needElevation(t)
	dir := t.TempDir()
	newKey := func(p string) error { return os.WriteFile(p, bytes.Repeat([]byte{7}, 32), 0o600) }
	h := &OSHost{NewKey: newKey, NewBlobKey: newKey}
	folder := filepath.Join(dir, "mirror")
	if err := h.MakeDir(Step{Path: folder, ACL: privateACL}); err != nil {
		t.Fatal(err)
	}
	if got := sddlOf(t, folder); !strings.HasPrefix(got, "O:BA") || !strings.Contains(got, "D:P") {
		t.Errorf("folder: %s", got)
	}
	if err := h.CheckExisting(Step{Path: folder, ACL: privateACL}); err != nil {
		t.Errorf("CheckExisting of a folder the installer made: %v", err)
	}
	file := filepath.Join(folder, "mirror.toml")
	if err := h.WriteFile(Step{Path: file, Data: []byte("version = 1\n"), ACL: privateACL}); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteFile(Step{Path: file, Data: []byte("x"), ACL: privateACL}); err == nil {
		t.Error("WriteFile overwrote a file")
	}
	key := filepath.Join(folder, "database.key")
	if err := h.CreateKey(Step{Path: key, ACL: &ACL{Owner: accountAdmins, Full: []string{accountSystem,
		accountAdmins}}}); err != nil {
		t.Fatal(err)
	}
	// The owner is Administrators and the protected list holds exactly the two entries, none inherited (no ID
	// flag). Windows may add the control flag AI (SE_DACL_AUTO_INHERITED) when SetSecurityInfo writes the list
	// (https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-control); it inherits nothing
	// into a protected list, so it changes no right.
	if got := sddlOf(t, key); !keySDDL.MatchString(got) {
		t.Errorf("key: %s", got)
	}
	if err := h.CheckExisting(Step{Kind: CreateKey, Path: key, ACL: &ACL{Owner: accountAdmins,
		Full: []string{accountSystem, accountAdmins}}}); err != nil {
		t.Errorf("CheckExisting of a key the installer made: %v", err)
	}
	plain := filepath.Join(dir, "plain", "sub")
	if err := h.MakeDir(Step{Path: plain}); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteFile(Step{Path: filepath.Join(plain, "f"), Data: []byte("x")}); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsHostChecks(t *testing.T) {
	h := &OSHost{}
	// A folder of the test account: its owner is neither SYSTEM nor Administrators when the test is not
	// elevated, and its list gives the account full control in any case.
	if err := h.CheckExisting(Step{Path: t.TempDir(), ACL: privateACL}); err == nil {
		t.Error("CheckExisting kept a folder of the test account")
	}
	// A step without a list, such as the folder of the program, is checked as well.
	if err := h.CheckExisting(Step{Path: t.TempDir()}); err == nil {
		t.Error("CheckExisting kept a folder of the test account for a step without a list")
	}
	short := filepath.Join(t.TempDir(), "short.key")
	if err := os.WriteFile(short, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.CheckExisting(Step{Kind: CreateKey, Path: short}); err == nil ||
		!strings.Contains(err.Error(), "a key has 32") {
		t.Errorf("CheckExisting of a short key: %v", err)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	net := filepath.Join(sys, "net.exe")
	if got, err := h.FindTool(filepath.Join(sys, "missing.exe"), net); got != net || err != nil {
		t.Errorf("FindTool: %q %v", got, err)
	}
	if _, err := h.FindTool(filepath.Join(sys, "missing.exe")); err == nil {
		t.Error("FindTool found a missing program")
	}
	if _, _, err := attributes(&ACL{Owner: "mirror-test-no-such-account"}); err == nil {
		t.Error("attributes of an unknown account")
	}
}

func TestWindowsHostService(t *testing.T) {
	h := &OSHost{}
	if cfg, err := h.ServiceConfig("mirror-test-missing"); cfg != nil || err != nil {
		t.Errorf("ServiceConfig: %v %v", cfg, err)
	}
	if _, err := h.UserInfo("mirror"); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("UserInfo: %v", err)
	}
	// The command line of a service is the one of mgr.CreateService.
	for _, args := range [][]string{{`C:\Program Files\mirror\mirror.exe`, "serve", "--config",
		`C:\ProgramData\mirror\mirror.toml`}, {`a"b`, `c d\`, "", `e\"f`}} {
		want := syscall.EscapeArg(args[0])
		for _, a := range args[1:] {
			want += " " + syscall.EscapeArg(a)
		}
		if got := windowsCommandLine(args); got != want {
			t.Errorf("windowsCommandLine(%q) = %q, want %q", args, got, want)
		}
	}
}
