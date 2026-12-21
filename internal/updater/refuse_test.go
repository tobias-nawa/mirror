// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updater

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/installer"
	"github.com/tobias-nawa/mirror/internal/release"
	"github.com/tobias-nawa/mirror/internal/releasefiles"
)

// TestRefusals checks that every refusal before the swap exits 1 with its reason and changes nothing.
func TestRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*env)
		args   []string
		want   string
	}{
		"package manager": {change: func(e *env) { e.c.Packager = "Debian" }, want: "built by Debian"},
		"machine":         {change: func(e *env) { e.c.machine = failMachine }, want: "no machine"},
		"not installed": {change: func(e *env) {
			e.c.machine = machineAt(e, "linux", "/usr/bin/mirror", false)
		}, want: "/usr/bin/mirror was not installed by mirror install"},
		"unknown system": {change: func(e *env) {
			e.c.machine = machineAt(e, "plan9", "/bin/mirror", false)
		}, want: "was not installed"},
		"no root": {change: func(e *env) {
			e.c.machine = machineAt(e, "linux", "/usr/local/bin/mirror", false)
		}, want: "run it as root"},
		"no administrator": {change: func(e *env) {
			e.c.machine = machineAt(e, "windows", `C:\Program Files\mirror\mirror.exe`, false)
		}, want: "runs as administrator"},
		"changed unit": {change: func(e *env) {
			e.write(e.l.Unit, "[Service]\nExecStart=/bin/sh\n")
		}, want: "differs from the one that mirror install writes"},
		"config": {change: func(e *env) {
			e.c.Settings = func(string) (Settings, error) { return Settings{}, errors.New("broken") }
		}, want: "the config file"},
		"schema": {change: func(e *env) {
			e.c.Schema = func() (int, error) { return 0, errors.New("no migrations") }
		}, want: "no migrations"},
		"broken state": {change: func(e *env) { e.write(e.l.ConfigFolderFile(stateName), "x\n") },
			want: "release-state"},
		"fetch":        {change: func(e *env) { e.files = map[string][]byte{} }, want: "fetch release-manifest"},
		"no systemctl": {change: func(e *env) { e.h.findErr = errors.New("no systemctl") }, want: "no systemctl"},
		"short download": {change: func(e *env) { e.short["/latest/download/"+program("v0.4.2")] = true },
			want: "download " + program("v0.4.2")},
		"left folder": {change: func(e *env) {
			e.mkdir(e.l.Incoming())
			e.write(e.l.Incoming()+"/x", "x")
		}, want: "mirror update: "},
		"year": {change: func(e *env) { e.clock = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
			args: []string{"--apply", "--yes", "--version", "v0.4.2"}, want: "Nothing was changed"},
		"refused": {change: func(e *env) { e.signer.Main = e.signer.Spare }, want: "nothing was changed"},
		"no program": {change: func(e *env) {
			r := rel("v0.4.2", 17)
			r.Files = map[string][]byte{"install.sh": []byte("x")}
			e.publish(r)
		}, want: "has no program"},
		"older schema": {change: func(e *env) { e.c.Schema = func() (int, error) { return 30, nil } },
			want: "reads an older database schema"},
		"restore":   {args: []string{"--restore", "mirror.db.schema-1.x.backup"}, want: "needs mirror backup restore"},
		"dev build": {change: func(e *env) { e.c.Version = "dev" }, want: "is not a release"},
		"wrong hash": {change: func(e *env) {
			e.files["/latest/download/"+program("v0.4.2")] = []byte("evil program v0.4.")
		}, want: "SHA-256"},
		"missing program": {change: func(e *env) { delete(e.files, "/latest/download/"+program("v0.4.2")) },
			want: "fetch " + program("v0.4.2")},
		"refused question": {change: func(e *env) { e.tty, e.answer = true, "n\n" }, args: []string{"--apply"},
			want: "not confirmed"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.publish(rel("v0.4.2", 17))
			if c.change != nil {
				c.change(e)
			}
			args := c.args
			if args == nil {
				args = []string{"--apply", "--yes"}
			}
			code, _, errw := e.run(args...)
			if code != exitFail || !strings.Contains(errw, c.want) {
				t.Errorf("exit %d: %s, want %q", code, errw, c.want)
			}
			if e.read(e.l.Binary) != "old program" || (name != "left folder" && e.read(e.l.Incoming()) != "(missing)") {
				t.Errorf("a refusal changed the program: %q %q", e.read(e.l.Binary), e.read(e.l.Incoming()))
			}
		})
	}
}

func TestClientFails(t *testing.T) {
	e := newEnv(t)
	e.c.online = nil
	saved := newClient
	newClient = func() (releasefiles.Doer, error) { return nil, errors.New("no client") }
	t.Cleanup(func() { newClient = saved })
	if code, _, errw := e.run(); code != exitFail || !strings.Contains(errw, "no client") {
		t.Errorf("exit %d: %s", code, errw)
	}
}

func failMachine() (installer.Machine, error) { return installer.Machine{}, errors.New("no machine") }

func machineAt(e *env, goos, exe string, privileged bool) func() (installer.Machine, error) {
	return func() (installer.Machine, error) {
		return installer.Machine{GOOS: goos, Paths: installer.SystemPaths{Home: "/srv/u", UID: 1000,
			ProgramFiles: `C:\Program Files`, ProgramData: `C:\ProgramData`, SystemDir: `C:\Windows\System32`},
			Exe: exe, Privileged: privileged, Host: e.h}, nil
	}
}

func TestUsage(t *testing.T) {
	e := newEnv(t)
	for _, args := range [][]string{{"extra"}, {"--version", "latest"}, {"--wait", "0s"}, {"--nope"}} {
		if code, _, _ := e.run(args...); code != exitUsage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if code, _, _ := e.run("--help"); code != exitOK {
		t.Errorf("--help: exit %d", code)
	}
}

func TestDefaults(t *testing.T) {
	c := Command{}.withDefaults()
	if c.machine == nil || c.check == nil || c.now().IsZero() || c.member() {
		t.Fatal("defaults")
	}
	c.sleep(0)
	src, err := c.online("")
	if err != nil || !strings.Contains(src.String(), "/latest/download/") {
		t.Errorf("%v %v", src, err)
	}
}

func TestStateFile(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/release-state"
	id := release.KeyID([]byte("k"))
	if err := writeState(path, release.State{Sequence: 9, Revoked: []string{id}}); err != nil {
		t.Fatal(err)
	}
	st, err := readState(path, 4)
	if err != nil || st.Sequence != 9 || len(st.Revoked) != 1 || st.Revoked[0] != id {
		t.Fatalf("%+v %v", st, err)
	}
	if st, _ := readState(path, 20); st.Sequence != 20 {
		t.Errorf("the number inside the binary is the floor: %+v", st)
	}
	if st, err := readState(dir+"/missing", 3); err != nil || st.Sequence != 3 {
		t.Errorf("missing file: %+v %v", st, err)
	}
	if _, err := readState(dir, 3); err == nil {
		t.Error("a folder read as the state")
	}
}

func TestStateRefuses(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"", "x", stateHeader + "\n", stateHeader + "\nsequence 01\n",
		stateHeader + "\nsequence 1\nrevoke x\n", stateHeader + "\nsequence 1", strings.Repeat("a\n", maxState)} {
		if _, err := parseState([]byte(bad)); err == nil {
			t.Errorf("%q passed", bad)
		}
	}
	if err := writeState(dir+"/missing/release-state", release.State{}); err == nil {
		t.Error("a write into a missing folder")
	}
	if err := writeState(dir, release.State{}); err == nil {
		t.Error("a write over a folder")
	}
	if err := os.WriteFile(dir+"/f", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeMissing(dir); err == nil {
		t.Error("removeMissing of a folder that is not empty")
	}
}

func TestPrintableAndLogHint(t *testing.T) {
	if printable("v1") != "v1" || printable("a\x1b") == "a\x1b" || printable(strings.Repeat("a", 65)) ==
		strings.Repeat("a", 65) {
		t.Error("printable")
	}
	for m, want := range map[installer.Mode]string{installer.LinuxSystem: "journalctl -u",
		installer.LinuxUser: "--user", installer.Darwin: "mirror.log", installer.Windows: "event log"} {
		l, _ := installer.NewLayout(m, installer.SystemPaths{Home: "/srv/u", UID: 1000,
			ProgramFiles: `C:\Program Files`, ProgramData: `C:\ProgramData`, SystemDir: `C:\Windows\System32`})
		if got := logHint(l); !strings.Contains(got, want) {
			t.Errorf("%v: %s", m, got)
		}
	}
}

func TestKeepStateFails(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.1", 12))
	if os.Getuid() == 0 {
		t.Skip("root writes into any folder")
	}
	// The config folder turns read-only after the run took its lock there.
	online := e.c.online
	e.c.online = func(tag string) (releasefiles.Source, error) {
		if err := os.Chmod(e.real(e.l.ConfigDir), 0o500); err != nil {
			t.Fatal(err)
		}
		return online(tag)
	}
	t.Cleanup(func() { _ = os.Chmod(e.real(e.l.ConfigDir), 0o700) })
	// run runs the command, which cannot remove its lock either, and then removes the lock as a person would.
	run := func(args ...string) (int, string) {
		code, _, errw := e.run(args...)
		if !strings.Contains(errw, "cannot remove the lock") {
			t.Errorf("no word on the lock left behind: %s", errw)
		}
		if err := os.Chmod(e.real(e.l.ConfigDir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(e.real(e.l.ConfigFolderFile(lockName))); err != nil {
			t.Fatal(err)
		}
		return code, errw
	}
	if code, errw := run("--apply"); code != exitFail || !strings.Contains(errw, "cannot write") {
		t.Errorf("exit %d: %s", code, errw)
	}
	rv := rel("v0.4.0", 5)
	rv.Revoke = []string{release.KeyID(e.signer.Main.Blob)}
	files := e.publish(rv)
	e.files["/latest/download/release-manifest.sig"] = e.signer.Spare.Sign(release.NamespaceRelease,
		files["release-manifest"])
	e.c.Sequence = 12
	if code, errw := run("--apply"); code != exitFail || !strings.Contains(errw, "cannot write") {
		t.Errorf("revocation: exit %d: %s", code, errw)
	}
	r := rel("v0.4.2", 17)
	e.publish(r)
	if code, errw := run("--apply", "--yes"); code != exitFail || !strings.Contains(errw, "runs, but") {
		t.Errorf("exit %d: %s", code, errw)
	}
}

func TestReadOnlyProgramFolder(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes into any folder")
	}
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	if err := os.Chmod(e.real(e.l.BinaryDir), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(e.real(e.l.BinaryDir), 0o755) })
	if code, _, errw := e.run("--apply", "--yes"); code != exitFail || !strings.Contains(errw, "permission") {
		t.Errorf("exit %d: %s", code, errw)
	}
}
