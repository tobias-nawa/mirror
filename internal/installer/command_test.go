// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"io"
	"strings"
	"testing"
)

// withSystem makes the commands see the system of the test.
func withSystem(t *testing.T, tg target, err error) {
	t.Helper()
	old := currentSystem
	currentSystem = func(Command) (target, error) { return tg, err }
	t.Cleanup(func() { currentSystem = old })
}

// testCommand answers its questions with answer, from a terminal or not.
func testCommand(answer string, terminal bool) Command {
	return Command{DefaultConfig: testDefaults, Ask: func() (io.Reader, bool) {
		return strings.NewReader(answer), terminal
	}}
}

func TestInstallCommand(t *testing.T) {
	for _, tc := range []struct {
		name       string
		goos       string
		privileged bool
		fail       string
		args       []string
		terminal   bool
		answer     string
		code       int
		out, err   string
		changed    bool
	}{
		{"dry run", "linux", false, "", nil, false, "", exitOK, "Dry run: nothing changed", "", false},
		{"user dry run", "linux", false, "", []string{"--user"}, false, "", exitOK,
			"/srv/alice/.config/mirror/mirror.toml", "", false},
		{"not root", "linux", false, "", []string{"--apply"}, false, "", exitFail, "", "run it as root", false},
		{"not administrator", "windows", false, "", []string{"--apply"}, false, "", exitFail, "",
			"as administrator", false},
		{"no terminal", "linux", true, "", []string{"--apply"}, false, "", exitFail, "",
			"Pass --yes with --apply", false},
		{"answer no", "darwin", true, "", []string{"--apply"}, true, "n\n", exitFail, "",
			"canceled; nothing changed", false},
		{"answer yes", "linux", true, "", []string{"--apply"}, true, "y\n", exitOK, "done: ", "", true},
		{"yes", "windows", true, "", []string{"--apply", "--yes"}, false, "", exitOK, "done: ", "", true},
		{"user apply", "linux", false, "", []string{"--user", "--apply"}, false, "", exitOK, "done: ", "", true},
		{"apply fails", "linux", false, "MakeDir", []string{"--user", "--apply"}, false, "", exitFail, "",
			"Fix the cause and run the command again", false},
		{"plan fails", "linux", false, "Exists", nil, false, "", exitFail, "", "cannot read", false},
		{"user on macOS", "darwin", false, "", []string{"--user"}, false, "", exitUsage, "",
			"--user is for Linux only", false},
		{"other system", "plan9", false, "", nil, false, "", exitFail, "", "not on plan9", false},
		{"wrong flag", "linux", false, "", []string{"--force"}, false, "", exitUsage, "", "", false},
		{"argument", "linux", false, "", []string{"now"}, false, "", exitUsage, "", "unexpected argument", false},
		{"help", "linux", false, "", []string{"-h"}, false, "", exitOK, "", "-apply", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFake()
			if tc.fail != "" {
				h.fail[tc.fail] = errFake
			}
			withSystem(t, target{goos: tc.goos, paths: testSystem, host: h, exe: "/build/mirror",
				privileged: tc.privileged}, nil)
			var out, errOut strings.Builder
			code := testCommand(tc.answer, tc.terminal).Install(tc.args, &out, &errOut)
			if code != tc.code || !strings.Contains(out.String(), tc.out) || !strings.Contains(errOut.String(), tc.err) {
				t.Errorf("exit %d, want %d\nstdout %s\nstderr %s", code, tc.code, out.String(), errOut.String())
			}
			if changed := len(h.calls) > 0; changed != tc.changed {
				t.Errorf("changes %q", h.calls)
			}
		})
	}
}

func TestUninstallCommand(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		fail string
		code int
		out  string
	}{
		{"dry run", nil, "", exitOK, "Kept: /etc/mirror"},
		{"nothing to remove", []string{"--purge", "--apply"}, "", exitOK, "Nothing to change."},
		{"plan fails", nil, "Exists", exitFail, ""},
		{"wrong flag", []string{"--all"}, "", exitUsage, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFake()
			if tc.fail != "" {
				h.fail[tc.fail] = errFake
			}
			withSystem(t, target{goos: "linux", paths: testSystem, host: h, exe: "/build/mirror", privileged: true},
				nil)
			var out, errOut strings.Builder
			code := testCommand("", false).Uninstall(tc.args, &out, &errOut)
			if code != tc.code || !strings.Contains(out.String(), tc.out) {
				t.Errorf("exit %d, want %d\nstdout %s\nstderr %s", code, tc.code, out.String(), errOut.String())
			}
		})
	}
}

func TestCommandSystemErrors(t *testing.T) {
	withSystem(t, target{}, errFake)
	var out, errOut strings.Builder
	if code := testCommand("", false).Install(nil, &out, &errOut); code != exitFail ||
		!strings.Contains(errOut.String(), "fake failure") {
		t.Errorf("exit %d: %s", code, errOut.String())
	}
	withSystem(t, target{goos: "linux", host: newFake()}, nil)
	errOut.Reset()
	if code := testCommand("", false).Install([]string{"--user"}, &out, &errOut); code != exitFail ||
		!strings.Contains(errOut.String(), "home folder") {
		t.Errorf("exit %d: %s", code, errOut.String())
	}
}

// TestRealSystem reads the running system; it changes nothing.
func TestRealSystem(t *testing.T) {
	tg, err := realSystem(Command{})
	if err != nil {
		t.Fatal(err)
	}
	if tg.exe == "" || tg.host == nil || tg.goos == "" {
		t.Errorf("%+v", tg)
	}
	if env := runEnv(); !strings.HasPrefix(env[0], "PATH=") || env[1] != "LC_ALL=C" {
		t.Errorf("env %q", env)
	}
	if printable("a\x1bb") != "a?b" {
		t.Error(printable("a\x1bb"))
	}
}
