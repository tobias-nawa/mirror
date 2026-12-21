// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
)

func stepAt(t *testing.T, p Plan, kind Kind, path string) Step {
	t.Helper()
	for _, s := range p.Steps {
		if s.Kind == kind && s.Path == path {
			return s
		}
	}
	t.Fatalf("no step %d for %s in\n%s", kind, path, strings.Join(stepsOf(p), "\n"))
	return Step{}
}

// TestWindowsServiceReadsConfigFolder checks that the service cannot add, replace, or delete a file in the folder of
// the config file and the keys, and that its socket folder lies in the data folder, which it writes.
func TestWindowsServiceReadsConfigFolder(t *testing.T) {
	l := mustLayout(Windows)
	p, err := Install(l, newFake(), testOptions)
	if err != nil {
		t.Fatal(err)
	}
	acl := stepAt(t, p, MakeDir, l.ConfigDir).ACL
	if slices.Contains(acl.Full, windowsUser) || !slices.Contains(acl.Read, windowsUser) {
		t.Errorf("config folder: full %q, read %q", acl.Full, acl.Read)
	}
	if !strings.HasPrefix(l.SocketDir, l.Data+`\`) {
		t.Errorf("socket folder %s is not in %s", l.SocketDir, l.Data)
	}
	if !slices.Contains(stepAt(t, p, MakeDir, l.Data).ACL.Full, windowsUser) {
		t.Error("the service cannot write its data folder")
	}
	if p.Questions[0] != "create the local group "+operators {
		t.Errorf("questions %q", p.Questions)
	}
}

func TestWindowsServiceRestartsOnExitCode(t *testing.T) {
	l := mustLayout(Windows)
	p, err := Install(l, newFake(), testOptions)
	if err != nil {
		t.Fatal(err)
	}
	r := stepAt(t, p, CreateService, l.Binary).Service.Recovery
	if !r.OnExitCode || r.Restarts != 3 || r.Delay.Seconds() != 5 {
		t.Errorf("recovery %+v", r)
	}
	for code, want := range map[int]bool{exitOK: false, exitFail: true, 4: true} {
		if got, ec := serviceExit(code); got != want || ec != exitCode(code) {
			t.Errorf("serviceExit(%d) = %v, %d", code, got, ec)
		}
	}
}

// TestWindowsServiceDefinition checks that a registered service is kept only with the program, the arguments, the
// account, and the SID type of the installer.
func TestWindowsServiceDefinition(t *testing.T) {
	l := mustLayout(Windows)
	for name, change := range map[string]func(*ServiceConfig){
		"program": func(c *ServiceConfig) { c.Command = `C:\Temp\other.exe serve` },
		"account": func(c *ServiceConfig) { c.Account = "LocalSystem" },
		"sid":     func(c *ServiceConfig) { c.UnrestrictedSID = false },
	} {
		h := installed(t, Windows)
		change(h.services[serviceName])
		if _, err := Install(l, h, testOptions); err == nil || !strings.Contains(err.Error(), "another program") {
			t.Errorf("%s: %v", name, err)
		}
	}
	h := installed(t, Windows)
	h.services[serviceName].Account = `nt service\MIRROR`
	p, err := Install(l, h, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	if s := stepAt(t, p, CreateService, l.Binary); s.Keep == "" {
		t.Error("an identical service is registered again")
	}
}

// TestKeptDefinitionIsChecked checks that a unit or a property list with the content of the installer is still
// checked for its owner and rights.
func TestKeptDefinitionIsChecked(t *testing.T) {
	for _, m := range []Mode{LinuxSystem, LinuxUser, Darwin} {
		l := mustLayout(m)
		h := installed(t, m)
		h.unsafe[l.Unit] = true
		if _, err := Install(l, h, testOptions); err == nil || !strings.Contains(err.Error(), "not safe to keep") {
			t.Errorf("%s: %v", m, err)
		}
	}
}

func TestExistingUserMustBeSystemAccount(t *testing.T) {
	l := mustLayout(LinuxSystem)
	for _, c := range []struct {
		info UserInfo
		fail error
		want string
	}{
		{UserInfo{UID: 1001, Shell: "/usr/sbin/nologin"}, nil, "not the id of a system account"},
		{UserInfo{UID: 0, Shell: "/usr/sbin/nologin"}, nil, "not the id of a system account"},
		{UserInfo{UID: 990, Shell: "/bin/bash"}, nil, "login shell"},
		{UserInfo{}, errFake, "cannot read the user"},
		{UserInfo{UID: 990, Shell: "/bin/false"}, nil, ""},
	} {
		h := newFake()
		h.users[linuxUser] = true
		h.accounts[linuxUser] = c.info
		if c.fail != nil {
			h.fail["UserInfo"] = c.fail
		}
		_, err := Install(l, h, testOptions)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%+v: %v, want %q", c.info, err, c.want)
		}
	}
}

// TestPurgeAsksForAccounts checks that a purge asks before it deletes an account, also when the folders are gone.
func TestPurgeAsksForAccounts(t *testing.T) {
	for _, m := range []Mode{LinuxSystem, Darwin, Windows} {
		h := newFake()
		for _, n := range []string{linuxUser, darwinUser, operators} {
			h.users[n], h.groups[n] = true, true
		}
		p, err := Uninstall(mustLayout(m), h, true, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Questions) != 1 || !strings.Contains(p.Questions[0], "accounts and groups") {
			t.Errorf("%s: questions %q", m, p.Questions)
		}
	}
	p, err := Uninstall(mustLayout(LinuxUser), newFake(), true, "")
	if err != nil || len(p.Questions) != 0 {
		t.Errorf("user mode with nothing to delete: %q %v", p.Questions, err)
	}
}

func TestCheckNoReparse(t *testing.T) {
	junction := map[string]uint32{`C:\ProgramData\mirror`: fileAttributeReparsePoint | 0x10}
	attrs := func(p string) (uint32, error) {
		if p == `C:\missing` {
			return 0, errFake
		}
		return junction[p] | 0x10, nil
	}
	for path, want := range map[string]string{
		`C:\ProgramData\mirror\data`: `C:\ProgramData\mirror is a junction`,
		`C:\ProgramData\mirror`:      "is a junction",
		`C:\ProgramData`:             "",
		`C:\missing`:                 errFake.Error(),
		`C:\`:                        "",
		`relative`:                   "",
	} {
		err := checkNoReparse(path, attrs)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
}

func TestCheckKeyFile(t *testing.T) {
	if err := checkKeyFile(0o600, keySize); err != nil {
		t.Error(err)
	}
	if err := checkKeyFile(0o600, keySize-1); err == nil {
		t.Error("a short key passed")
	}
}

func TestEscapeArg(t *testing.T) {
	for in, want := range map[string]string{
		"":                                   `""`,
		"serve":                              "serve",
		`C:\ProgramData\mirror\mirror.toml`:  `C:\ProgramData\mirror\mirror.toml`,
		`C:\Program Files\mirror\mirror.exe`: `"C:\Program Files\mirror\mirror.exe"`,
		`a"b`:                                `a\"b`,
		`a\"b`:                               `a\\\"b`,
		`C:\Program Files\`:                  `"C:\Program Files\\"`,
		"tab\there":                          "\"tab\there\"",
	} {
		if got := escapeArg(in); got != want {
			t.Errorf("escapeArg(%q) = %q, want %q", in, got, want)
		}
	}
	got := windowsCommandLine([]string{`C:\Program Files\mirror\mirror.exe`, "serve"})
	if got != `"C:\Program Files\mirror\mirror.exe" serve` {
		t.Errorf("windowsCommandLine: %q", got)
	}
}

func TestLineLog(t *testing.T) {
	var lines []string
	l := &lineLog{emit: func(s string) { lines = append(lines, s) }}
	for _, w := range []string{"first\r\nsec", "ond\n\n", strings.Repeat("x", maxLogLine+10), "\nlast"} {
		if n, err := l.Write([]byte(w)); n != len(w) || err != nil {
			t.Fatalf("Write: %d %v", n, err)
		}
	}
	l.Flush()
	want := []string{"first", "second", strings.Repeat("x", maxLogLine), "xxxxxxxxxx", "last"}
	if !slices.Equal(lines, want) {
		t.Errorf("lines %d %q", len(lines), lines)
	}
}

type fakeEntries struct{ info, errs []string }

func (f *fakeEntries) Info(_ uint32, m string) error {
	f.info = append(f.info, m)
	return nil
}

func (f *fakeEntries) Error(_ uint32, m string) error {
	f.errs = append(f.errs, m)
	return errors.New("full")
}

func TestLogged(t *testing.T) {
	el := &fakeEntries{}
	run := logged(func(_ context.Context, w io.Writer) int {
		fmt.Fprint(w, "mirror serve: no config file")
		return exitUsage
	}, el)
	if code := run(context.Background()); code != exitUsage {
		t.Errorf("exit code %d", code)
	}
	if !slices.Equal(el.info, []string{"mirror serve: no config file"}) ||
		!slices.Equal(el.errs, []string{"mirror serve ended with exit code 2"}) {
		t.Errorf("entries %q %q", el.info, el.errs)
	}
	el = &fakeEntries{}
	if code := logged(func(context.Context, io.Writer) int { return exitOK }, el)(context.Background()); code != 0 ||
		len(el.errs) != 0 {
		t.Errorf("a clean end: %d %q", code, el.errs)
	}
}

// TestServiceMayWrite checks that the check of a Windows folder in place trusts a write right of the service only
// where the installer gives it one.
func TestServiceMayWrite(t *testing.T) {
	l := mustLayout(Windows)
	p, err := Install(l, newFake(), testOptions)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{l.ConfigDir: false, l.Config: false, l.Key: true, l.Data: true,
		l.BinaryDir: false} {
		for _, s := range p.Steps {
			if s.Path == path && s.Kind != Remove && serviceMayWrite(s) != want {
				t.Errorf("%s: serviceMayWrite %v, want %v", path, !want, want)
			}
		}
	}
}

// TestUninstallDarwinStopsWhileLoaded checks that a removal deletes nothing while launchd still has the daemon.
func TestUninstallDarwinStopsWhileLoaded(t *testing.T) {
	l := mustLayout(Darwin)
	h := installed(t, Darwin)
	p, err := Uninstall(l, h, true, "")
	if err != nil {
		t.Fatal(err)
	}
	h.fail["Run "+launchctl+" bootout"] = &ExitError{Program: "launchctl", Code: 5}
	h.loaded = true
	if err := p.Apply(h, &strings.Builder{}); !errors.Is(err, errStillThere) {
		t.Fatalf("error %v", err)
	}
	if _, ok := h.files[l.Unit]; !ok {
		t.Error("the property list was removed while the daemon is loaded")
	}
	for _, c := range h.calls {
		if strings.HasPrefix(c, "remove") || strings.Contains(c, "-delete") {
			t.Errorf("change %q while the daemon is loaded", c)
		}
	}
	// launchctl print fails for a daemon that is gone: the removal goes on.
	h.loaded = false
	if err := p.Apply(h, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.files[l.Unit]; ok {
		t.Error("the property list stayed")
	}
	h.fail["Run "+launchctl+" print"] = errFake
	if err := p.Apply(h, &strings.Builder{}); !errors.Is(err, errFake) {
		t.Errorf("a launchctl that does not start: %v", err)
	}
}
