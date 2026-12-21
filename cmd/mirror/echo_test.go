// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/installer"
)

func TestSecretLike(t *testing.T) {
	for s, want := range map[string]bool{
		"0123456789abcdef":            false,
		strings.Repeat("a", 31):       false,
		strings.Repeat("A", 32):       true,
		"x" + strings.Repeat("9", 64): true,
		"MIRROR_Pull_x":               true,
		"mirror_api_\xff":             true,
		"create":                      false,
	} {
		if got := secretLike(s); got != want {
			t.Errorf("secretLike(%q) = %v, want %v", s, got, want)
		}
	}
	if got := echoArg("a\x1bb"); got != "a?b" {
		t.Errorf("echoArg = %q", got)
	}
}

// TestNoEcho runs commands that mirror refuses with a token, the secret of a token, or a bad switch value in an
// argument, and checks that the message never repeats it.
func TestNoEcho(t *testing.T) {
	tok := fakeToken("pull")
	secret := tok[len(tok)-64:]
	for _, c := range []struct {
		args  []string
		code  int
		value string
	}{
		{[]string{tok}, exitUsage, tok},
		{[]string{"config", tok}, exitUsage, tok},
		{[]string{"token", tok}, exitUsage, tok},
		{[]string{"token", secret}, exitUsage, secret},
		{[]string{"token", "revoke", "--yes", secret, "--config", "unused.toml"}, exitFail, secret},
		{[]string{"token", "revoke", "--" + tok}, exitFail, tok},
		{[]string{"token", "create", "--json=" + secret}, exitFail, secret},
		{[]string{"token", "revoke", "--yes=maybe", "0123456789abcdef"}, exitUsage, "maybe"},
		{[]string{"token", "list", "--json=perhaps"}, exitUsage, "perhaps"},
		{[]string{"token", "revoke", "--", "--yes=maybe", "0123456789abcdef"}, exitUsage, "maybe"},
	} {
		code, out, errOut := cli(c.args...)
		if code != c.code || strings.Contains(out+errOut, c.value) || strings.Contains(errOut, secret) {
			t.Errorf("%.40q = %d, stdout %q, stderr %q", c.args, code, out, errOut)
		}
	}
	if err := checkTokenID(secret); err == nil || strings.Contains(err.Message, secret) {
		t.Errorf("checkTokenID of a secret: %v", err)
	}
}

// TestNoFlagEcho gives every command an argument that starts with "-" and looks like a session secret, a pull
// token, an API token, or the secret of a token, alone and as the value of a switch. The flag package would repeat
// it in "flag provided but not defined: -<argument>" (issue #271); no message may hold it.
func TestNoFlagEcho(t *testing.T) {
	values := []string{
		"-Zm9vYmFyLXNlc3Npb24tc2VjcmV0LWZvci10ZXN0cw", // a session secret, base64url
		"-" + fakeToken("pull"),
		"--" + fakeToken("api"),
		"-" + strings.Repeat("9f", 32), // the secret of a token
	}
	commands := [][]string{{"serve"}, {"status"}, {"config", "init"}, {"config", "check"}, {"config", "show"},
		{"config", "reload"}, {"token", "create"}, {"token", "list"}, {"token", "rotate"}, {"token", "revoke"},
		{"audit", "export"}, {"session", "list"}, {"session", "end"}}
	for _, cmd := range commands {
		for _, v := range values {
			for _, arg := range []string{v, "--json=" + v} {
				code, out, errOut := cli(append(slices.Clone(cmd), arg)...)
				if code == exitOK || strings.Contains(out+errOut, v[1:]) {
					t.Errorf("%v with %.12q: %d, stdout %q, stderr %q", cmd, arg, code, out, errOut)
				}
			}
		}
	}
}

// TestFlagHelp: -h still prints the flags of a command, and a wrong flag says how to see them.
func TestFlagHelp(t *testing.T) {
	code, _, errOut := cli("config", "check", "-h")
	if code != exitOK || !strings.Contains(errOut, "Usage of mirror config check:") ||
		!strings.Contains(errOut, "-skip-secrets") {
		t.Errorf("-h: %d %q", code, errOut)
	}
	code, _, errOut = cli("token", "list", "--colour")
	if code != exitUsage || !strings.Contains(errOut, "run mirror token list -h for the flags") ||
		strings.Contains(errOut, "colour") {
		t.Errorf("a wrong flag: %d %q", code, errOut)
	}
}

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
