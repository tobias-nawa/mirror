// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"errors"
	"strings"
	"testing"
)

func TestNewLayout(t *testing.T) {
	for _, tc := range []struct {
		mode                          Mode
		binary, config, key, data, so string
		unit                          string
	}{
		{LinuxSystem, "/usr/local/bin/mirror", "/etc/mirror/mirror.toml", "/etc/mirror/database.key",
			"/var/lib/mirror", "/run/mirror", "/etc/systemd/system/mirror.service"},
		{LinuxUser, "/srv/alice/.local/bin/mirror", "/srv/alice/.config/mirror/mirror.toml",
			"/srv/alice/.config/mirror/database.key", "/srv/alice/.local/share/mirror", "/run/user/1000/mirror",
			"/srv/alice/.config/systemd/user/mirror.service"},
		{Darwin, "/usr/local/bin/mirror", "/Library/Application Support/mirror/mirror.toml",
			"/Library/Application Support/mirror/database.key", "/Library/Application Support/mirror/data",
			"/Library/Application Support/mirror/run", "/Library/LaunchDaemons/mirror.plist"},
		{Windows, `C:\Program Files\mirror\mirror.exe`, `C:\ProgramData\mirror\mirror.toml`,
			`C:\ProgramData\mirror\database.key`, `C:\ProgramData\mirror\data`, `C:\ProgramData\mirror\data\run`, ""},
	} {
		l, err := NewLayout(tc.mode, testSystem)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{l.Binary, l.Config, l.Key, l.Data, l.SocketDir, l.Unit}
		want := []string{tc.binary, tc.config, tc.key, tc.data, tc.so, tc.unit}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%s:\n got %q\nwant %q", tc.mode, got, want)
		}
	}
}

func TestNewLayoutRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode Mode
		sys  SystemPaths
		want string
	}{
		{"no home", LinuxUser, SystemPaths{UID: 1000}, "home folder"},
		{"relative home", LinuxUser, SystemPaths{Home: "home/alice", UID: 1000}, "not an absolute path"},
		{"home with a space", LinuxUser, SystemPaths{Home: "/srv/al ice", UID: 1000}, "holds the character"},
		{"home with a quote", LinuxUser, SystemPaths{Home: "/srv/al'ice", UID: 1000}, "holds the character"},
		{"home with dots", LinuxUser, SystemPaths{Home: "/srv/../etc", UID: 1000}, `holds ".."`},
		{"root", LinuxUser, SystemPaths{Home: "/root", UID: 0}, "other than root"},
		{"long", LinuxUser, SystemPaths{Home: "/" + strings.Repeat("a", 1100), UID: 1000}, "longer than"},
		{"no drive", Windows, SystemPaths{ProgramFiles: `\Program Files`, ProgramData: `C:\ProgramData`,
			SystemDir: `C:\Windows`}, "drive letter"},
		{"bad data", Windows, SystemPaths{ProgramFiles: `C:\Program Files`, ProgramData: `C:\Program"Data`,
			SystemDir: `C:\Windows`}, "ProgramData"},
		{"unknown", Mode(0), testSystem, "unknown installation mode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewLayout(tc.mode, tc.sys)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
		})
	}
	// Program Files (x86) has a space and parentheses, which Windows paths may hold.
	if _, err := NewLayout(Windows, SystemPaths{ProgramFiles: `C:\Program Files (x86)`,
		ProgramData: `D:\ProgramData`, SystemDir: `C:\Windows\system32`}); err != nil {
		t.Error(err)
	}
}

func TestModeString(t *testing.T) {
	for m, want := range map[Mode]string{LinuxSystem: "Linux server", LinuxUser: "Linux single user",
		Darwin: "macOS", Windows: "Windows"} {
		if !strings.Contains(m.String(), want) {
			t.Errorf("%d: %q", m, m.String())
		}
	}
}

func TestConfigFile(t *testing.T) {
	for _, tc := range []struct {
		mode Mode
		want []string
		not  string
	}{
		{LinuxSystem, []string{"dir = '/var/lib/mirror/storage'", "path = '/var/lib/mirror/mirror.db'",
			"key_file = '/etc/mirror/database.key'", "ca_dir = '/var/lib/mirror/ca'", "socket_dir = '/run/mirror'",
			"group = 'mirror-operators'"}, ""},
		{LinuxUser, []string{"socket_dir = '/run/user/1000/mirror'"}, "group ="},
		{Windows, []string{`key_file = 'C:\ProgramData\mirror\database.key'`,
			`dir = 'C:\ProgramData\mirror\data\storage'`, `socket_dir = 'C:\ProgramData\mirror\data\run'`}, ""},
	} {
		got, err := ConfigFile(testDefaults, mustLayout(tc.mode))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range tc.want {
			if !strings.Contains(got, "\n"+w+"\n") {
				t.Errorf("%s: no line %q in\n%s", tc.mode, w, got)
			}
		}
		if tc.not != "" && strings.Contains(got, "\n"+tc.not) {
			t.Errorf("%s: line %q", tc.mode, tc.not)
		}
	}
	l := mustLayout(LinuxSystem)
	if _, err := ConfigFile(testDefaults+testDefaults, l); err == nil {
		t.Error("a line found twice was set")
	}
	l.Key = "/etc/mir'ror/key"
	if _, err := ConfigFile(testDefaults, l); err == nil || !strings.Contains(err.Error(), "cannot be written") {
		t.Errorf("error %v", err)
	}
	if _, err := tomlLine("dir", "a\nb"); err == nil {
		t.Error("a line break was written")
	}
}

func TestExitError(t *testing.T) {
	e := &ExitError{Program: "useradd", Code: 9}
	if e.Error() != "useradd ended with exit code 9" {
		t.Error(e.Error())
	}
	var target *ExitError
	if !errors.As(error(e), &target) {
		t.Error("errors.As")
	}
}
