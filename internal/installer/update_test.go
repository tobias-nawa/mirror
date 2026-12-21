// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestFindInstallation(t *testing.T) {
	for _, c := range []struct {
		goos, exe string
		want      Mode
	}{
		{"linux", "/usr/local/bin/mirror", LinuxSystem},
		{"linux", "/srv/alice/.local/bin/mirror", LinuxUser},
		{"darwin", "/usr/local/bin/mirror", Darwin},
		{"windows", `c:\program files\mirror\MIRROR.EXE`, Windows},
	} {
		l, err := FindInstallation(c.goos, testSystem, c.exe)
		if err != nil || l.Mode != c.want {
			t.Errorf("%s %s: %v %v", c.goos, c.exe, l.Mode, err)
		}
	}
	for _, c := range [][2]string{{"linux", "/usr/bin/mirror"}, {"darwin", "/opt/homebrew/bin/mirror"},
		{"plan9", "/bin/mirror"}, {"windows", `C:\tools\mirror.exe`}} {
		if _, err := FindInstallation(c[0], testSystem, c[1]); !errors.Is(err, ErrNotInstalled) ||
			!strings.Contains(err.Error(), c[1]) {
			t.Errorf("%v: %v", c, err)
		}
	}
	// A user layout that cannot be built is skipped, not an error of its own.
	if _, err := FindInstallation("linux", SystemPaths{}, "/usr/local/bin/mirror"); err != nil {
		t.Errorf("no home folder: %v", err)
	}
}

func TestUpdatePaths(t *testing.T) {
	l, w := mustLayout(LinuxSystem), mustLayout(Windows)
	for got, want := range map[string]string{
		l.Previous(): "/usr/local/bin/mirror.previous", l.Incoming(): "/usr/local/bin/mirror.new",
		w.Previous(): `C:\Program Files\mirror\mirror.previous.exe`, w.Incoming(): `C:\Program Files\mirror\mirror.new.exe`,
		l.DataFile("updated"): "/var/lib/mirror/updated", l.ConfigFolderFile("release-state"): "/etc/mirror/release-state",
		strings.Join(l.StatusArgv(), " "): "/usr/local/bin/mirror status --config /etc/mirror/mirror.toml",
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

func TestCheckDefinition(t *testing.T) {
	for _, m := range []Mode{LinuxSystem, LinuxUser, Darwin} {
		l := mustLayout(m)
		f := newFake()
		f.files[l.Unit] = []byte(map[Mode]func(Layout) string{LinuxSystem: systemUnit, LinuxUser: userUnit,
			Darwin: launchdPlist}[m](l))
		if err := CheckDefinition(l, f); err != nil {
			t.Errorf("%v: %v", m, err)
		}
		f.files[l.Unit] = append(f.files[l.Unit], '#')
		if err := CheckDefinition(l, f); err == nil || !strings.Contains(err.Error(), "differs") {
			t.Errorf("%v changed: %v", m, err)
		}
		f.fail["ReadFile"] = errFake
		if err := CheckDefinition(l, f); err == nil || !strings.Contains(err.Error(), "cannot read") {
			t.Errorf("%v unreadable: %v", m, err)
		}
	}
	w := mustLayout(Windows)
	f := newFake()
	good := &ServiceConfig{Command: windowsCommandLine([]string{w.Binary, "serve", "--config", w.Config}),
		Account: `nt service\mirror`, UnrestrictedSID: true}
	f.services[serviceName] = good
	if err := CheckDefinition(w, f); err != nil {
		t.Error(err)
	}
	for _, cfg := range []*ServiceConfig{nil, {Command: good.Command, Account: "LocalSystem", UnrestrictedSID: true},
		{Command: `"C:\x.exe"`, Account: good.Account, UnrestrictedSID: true}, {Command: good.Command,
			Account: good.Account}} {
		f.services[serviceName] = cfg
		if err := CheckDefinition(w, f); err == nil {
			t.Errorf("%+v passed", cfg)
		}
	}
	f.fail["ServiceConfig"] = errFake
	if err := CheckDefinition(w, f); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Errorf("unreadable service: %v", err)
	}
	if err := CheckDefinition(Layout{Mode: 9}, newFake()); err == nil {
		t.Error("an unknown mode passed")
	}
}

// TestUpdateAndBackPlans checks the restart and the way back of every system with the fake host.
func TestUpdateAndBackPlans(t *testing.T) {
	want := map[Mode][3]string{
		LinuxSystem: {"run /usr/bin/systemctl restart mirror.service", "run /usr/bin/systemctl stop mirror.service",
			"run /usr/bin/systemctl start mirror.service"},
		LinuxUser: {"run /usr/bin/systemctl --user restart mirror.service",
			"run /usr/bin/systemctl --user stop mirror.service", "run /usr/bin/systemctl --user start mirror.service"},
		Darwin: {"run /bin/launchctl kickstart -k system/mirror", "run /bin/launchctl bootout system/mirror",
			"run /bin/launchctl bootstrap system /Library/LaunchDaemons/mirror.plist"},
		Windows: {"service start service  mirror", "service stop service   mirror", "service start service  mirror"},
	}
	for m, w := range want {
		checkPlans(t, m, w)
	}
	f := newFake()
	f.fail["FindTool"] = errFake
	if _, err := WithTools(mustLayout(LinuxSystem), f); err == nil {
		t.Error("WithTools without systemctl")
	}
}

// checkPlans applies the update and the way back of one system to the fake host. w holds the restart, the stop,
// and the start.
func checkPlans(t *testing.T, m Mode, w [3]string) {
	t.Helper()
	f := newFake()
	l, err := WithTools(mustLayout(m), f)
	if err != nil {
		t.Fatal(err)
	}
	f.files[l.Binary], f.files[l.Incoming()] = []byte("old"), []byte("new")
	if err := UpdatePlan(l, "updated", []byte("{}")).Apply(f, &strings.Builder{}); err != nil {
		t.Fatalf("%v: %v", m, err)
	}
	if string(f.files[l.Binary]) != "new" || string(f.files[l.Previous()]) != "old" ||
		string(f.files[l.DataFile("updated")]) != "{}" || !slices.Contains(f.calls, w[0]) {
		t.Errorf("%v update: %v %q", m, f.calls, f.files)
	}
	f.calls = nil
	if err := BackPlan(l, "updated", false).Apply(f, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if string(f.files[l.Binary]) != "old" || f.files[l.DataFile("updated")] != nil ||
		!slices.Contains(f.calls, w[1]) || slices.Contains(f.calls, w[2]) {
		t.Errorf("%v back: %v", m, f.calls)
	}
	if p := BackPlan(l, "updated", true); p.Steps[len(p.Steps)-1].String() == "" {
		t.Error("no start step")
	} else if got := callOf(p.Steps[len(p.Steps)-1]); got != w[2] {
		t.Errorf("%v start: %s, want %s", m, got, w[2])
	}
}

// callOf names a step the way the fake host records it.
func callOf(s Step) string {
	if s.Kind == Run {
		return "run " + strings.Join(s.Argv, " ")
	}
	return "service " + s.String()
}

func TestUpdateStepText(t *testing.T) {
	l := mustLayout(LinuxSystem)
	p := UpdatePlan(l, "updated", nil)
	text := p.Steps[1].String() + "\n" + BackPlan(l, "updated", false).Steps[1].String() + "\n" + p.Steps[3].String()
	for _, want := range []string{"swap program   /usr/local/bin/mirror -> /usr/local/bin/mirror.previous, " +
		"/usr/local/bin/mirror.new -> /usr/local/bin/mirror", "move program   /usr/local/bin/mirror.previous -> " +
		"/usr/local/bin/mirror", "/var/lib/mirror/updated, mode 0600, owner mirror:mirror"} {
		if !strings.Contains(text, want) {
			t.Errorf("%s\nwant %s", text, want)
		}
	}
	if s := updatedStep(mustLayout(Windows), `C:\x`, nil); s.ACL == nil || !slices.Contains(s.ACL.Full, windowsUser) {
		t.Errorf("Windows: %+v", s)
	}
	if s := updatedStep(mustLayout(Darwin), "/x", nil); s.Owner != darwinUser {
		t.Errorf("macOS: %+v", s)
	}
}

func TestMoveOnDisk(t *testing.T) {
	h := &OSHost{Root: t.TempDir()}
	dir := h.real("/bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTemp(t, dir, "mirror", "old")
	writeTemp(t, dir, "mirror.new", "new")
	swap := Step{Kind: Swap, Path: "/bin/mirror", Src: "/bin/mirror.new", Aside: "/bin/mirror.previous"}
	if err := h.Move(swap); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return "(missing)"
		}
		return string(b)
	}
	if read("mirror") != "new" || read("mirror.previous") != "old" || read("mirror.new") != "(missing)" {
		t.Errorf("after the swap: %s %s %s", read("mirror"), read("mirror.previous"), read("mirror.new"))
	}
	if err := h.Move(swap); err == nil {
		t.Error("a swap without a new program or over an old one passed")
	}
	if err := h.Move(Step{Kind: SwapBack, Path: "/bin/mirror", Src: "/bin/mirror.previous"}); err != nil {
		t.Fatal(err)
	}
	if read("mirror") != "old" || read("mirror.previous") != "(missing)" {
		t.Errorf("after the way back: %s %s", read("mirror"), read("mirror.previous"))
	}
	for _, s := range []Step{{Kind: SwapBack, Path: "/bin/mirror", Src: "/other/mirror.previous"},
		{Kind: Swap, Path: "/bin/mirror", Src: "/bin/mirror.new", Aside: "/other/mirror.previous"}} {
		if err := h.Move(s); err == nil || !strings.Contains(err.Error(), "one folder") {
			t.Errorf("%+v: %v", s, err)
		}
	}
	if h.Real("/x") != filepath.Join(h.Root, "x") {
		t.Error("Real")
	}
}

func TestCurrentMachine(t *testing.T) {
	m, err := CurrentMachine()
	if err != nil {
		t.Skipf("no system paths here: %v", err)
	}
	if m.GOOS != runtime.GOOS || m.Exe == "" || m.Host == nil {
		t.Errorf("%+v", m)
	}
}
