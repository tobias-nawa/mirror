// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/installer"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "version", args: []string{"version"}, wantCode: exitOK, wantStdout: "mirror dev (unknown) go"},
		{name: "version flag", args: []string{"--version"}, wantCode: exitOK, wantStdout: "mirror dev (unknown) go"},
		{name: "help", args: []string{"help"}, wantCode: exitOK, wantStdout: "Usage: mirror <command>"},
		{name: "no command", args: nil, wantCode: exitUsage, wantStderr: "Usage: mirror <command>"},
		{name: "unknown command", args: []string{"start"}, wantCode: exitUsage, wantStderr: `unknown command "start"`},
		{name: "install flag", args: []string{"install", "--force"}, wantCode: exitUsage, wantStderr: "-apply"},
		{name: "uninstall flag", args: []string{"uninstall", "--all"}, wantCode: exitUsage, wantStderr: "-purge"},
		{name: "update flag", args: []string{"update", "--force"}, wantCode: exitUsage, wantStderr: "-apply"},
		{name: "update elsewhere", args: []string{"update"}, wantCode: exitFail,
			wantStderr: "was not installed by mirror install"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := run(tt.args, &stdout, &stderr); got != tt.wantCode {
				t.Errorf("exit code = %d, want %d", got, tt.wantCode)
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
			if tt.wantStdout == "" && stdout.Len() != 0 {
				t.Errorf("stdout = %q, want it empty", stdout.String())
			}
			if tt.wantStderr == "" && stderr.Len() != 0 {
				t.Errorf("stderr = %q, want it empty", stderr.String())
			}
		})
	}
}

// TestInstalledConfigLoads checks that the config file of every installation loads and names the paths of its
// layout. The config check takes the paths of the system it runs on as absolute.
func TestInstalledConfigLoads(t *testing.T) {
	modes := []installer.Mode{installer.LinuxSystem, installer.LinuxUser, installer.Darwin}
	if runtime.GOOS == "windows" {
		modes = []installer.Mode{installer.Windows}
	}
	paths := installer.SystemPaths{Home: "/srv/alice", UID: 1000, ProgramFiles: `C:\Program Files`,
		ProgramData: `C:\ProgramData`, SystemDir: `C:\Windows\system32`}
	for _, m := range modes {
		l, err := installer.NewLayout(m, paths)
		if err != nil {
			t.Fatal(err)
		}
		text, err := installer.ConfigFile(config.DefaultFile, l)
		if err != nil {
			t.Fatal(err)
		}
		s, err := config.Load(l.Config, []byte(text))
		if err != nil {
			t.Fatalf("%s: %v", m, err)
		}
		if s.Database.KeyFile != l.Key || s.Host.SocketDir != l.SocketDir {
			t.Errorf("%s: key %q, socket folder %q", m, s.Database.KeyFile, s.Host.SocketDir)
		}
		if (s.Host.Group == "") != (m == installer.LinuxUser) {
			t.Errorf("%s: group %q", m, s.Host.Group)
		}
	}
	if installCommand.NewKey == nil || installCommand.NewBlobKey == nil || installCommand.DefaultConfig == "" {
		t.Error("the install command lacks a key writer or the default file")
	}
	if _, terminal := installCommand.Ask(); terminal {
		t.Log("the test runs on a terminal")
	}
}

func TestUpdateSequence(t *testing.T) {
	saved := sequence
	t.Cleanup(func() { sequence = saved })
	sequence = "x"
	var stdout, stderr bytes.Buffer
	if code := run([]string{"update"}, &stdout, &stderr); code != exitFail ||
		!strings.Contains(stderr.String(), "is not a number") {
		t.Errorf("exit %d: %s", code, stderr.String())
	}
}

func TestUpdateSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mirror.toml")
	data := "version = 1\n\n[policy]\ncooldown = \"5d\"\n\n[database]\npath = \"" +
		filepath.ToSlash(filepath.Join(dir, "m.db")) + "\"\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := updateSettings(path)
	if err != nil || s.Cooldown != 5*24*time.Hour || !strings.HasSuffix(s.Database, "m.db") {
		t.Fatalf("%+v %v", s, err)
	}
	if err := os.WriteFile(path, []byte("version = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := updateSettings(path); err != nil || s.Cooldown != 3*24*time.Hour {
		t.Errorf("default cooldown: %+v %v", s, err)
	}
	if err := os.WriteFile(path, []byte("version = 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := updateSettings(path); err == nil {
		t.Error("a broken config file")
	}
	if _, err := updateSettings(filepath.Join(dir, "missing.toml")); err == nil {
		t.Error("a missing config file")
	}
}
