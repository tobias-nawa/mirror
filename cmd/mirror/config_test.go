// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/config"
)

// cmdCase is one call of run with what it must print and return.
type cmdCase struct {
	name       string
	args       []string
	wantCode   int
	wantStdout string
	wantStderr string
}

func runCases(t *testing.T, cases []cmdCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stdout, stderr, code := call(c.args...)
			if code != c.wantCode {
				t.Errorf("exit code = %d, want %d\nstderr: %s", code, c.wantCode, stderr)
			}
			if !strings.Contains(stdout, c.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout, c.wantStdout)
			}
			if !strings.Contains(stderr, c.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, c.wantStderr)
			}
		})
	}
}

func call(args ...string) (stdout, stderr string, code int) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return out.String(), errOut.String(), code
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigCommands(t *testing.T) {
	t.Setenv(configEnv, "")
	t.Setenv("MIRROR_TEST_UNSET_SECRET", "")
	valid := writeFile(t, "mirror.toml", "version = 1\n[mirrors.npmjs]\ntype = \"npm\"\n"+
		"upstream = \"https://registry.npmjs.org/\"\n")
	invalid := writeFile(t, "bad.toml", "version = 1\n[policy]\ncooldwon = \"7d\"\nCooldown = \"7d\"\n")
	oidc := writeFile(t, "oidc.toml", "version = 1\n[user]\nweb_ui = false\n[admin]\nweb_ui = false\n[oidc]\n"+
		"issuer = \"https://login.example.com/\"\nclient_id = \"mirror\"\n"+
		"client_secret = \"env:MIRROR_TEST_UNSET_SECRET\"\n[oidc.role_map]\na = \"admin\"\n")
	warn := writeFile(t, "warn.toml", "version = 1\n[repository]\ntls = \"off\"\n")
	goName := writeFile(t, "go.toml", "version = 1\n[mirrors.go]\ntype = \"go\"\nupstream = \"https://proxy.golang.org/\"\n"+
		"[[mirrors.go.policy.deny]]\npackage = \"github.com/!burnt!sushi/toml\"\nreason = \"encoded form\"\n")
	large := writeFile(t, "large.toml", strings.Repeat("#", config.MaxFileSize+10))
	runCases(t, []cmdCase{
		{"config alone", []string{"config"}, exitUsage, "", "Usage: mirror config <command>"},
		{"config help", []string{"config", "help"}, exitOK, "Usage: mirror config <command>", ""},
		{"unknown config command", []string{"config", "restart"}, exitUsage, "", `unknown command "config restart"`},
		{"check ok", []string{"config", "check", "--config", valid}, exitOK, "ok: " + valid + ", version 1, 1 mirrors", ""},
		{"check findings", []string{"config", "check", "--config", invalid}, exitFail, "",
			invalid + ":3:1: unknown key. Fix the key and start again.\n" + invalid +
				":4:1: unknown key. Keys are matched exactly. Write cooldown.\n"},
		{"check without file", []string{"config", "check"}, exitUsage, "", "no config file. Name it with --config"},
		{"check missing file", []string{"config", "check", "--config", valid + ".missing"}, exitFail, "",
			"cannot read the config file"},
		{"check large file", []string{"config", "check", "--config", large}, exitFail, "", large + ":"},
		{"check positional", []string{"config", "check", valid}, exitUsage, "", "unexpected argument"},
		{"check unknown flag", []string{"config", "check", "--secrets"}, exitUsage, "", "flag provided but not defined"},
		{"check help", []string{"config", "check", "-h"}, exitOK, "", "-skip-secrets"},
		{"check secret", []string{"config", "check", "--config", oidc}, exitFail, "",
			"oidc.client_secret: the environment variable MIRROR_TEST_UNSET_SECRET is not set or is empty."},
		{"check skip secrets", []string{"config", "check", "--config", oidc, "--skip-secrets"}, exitOK, "ok: ", ""},
		{"check name rule of the type", []string{"config", "check", "--config", goName}, exitFail, "",
			goName + ":5:1: mirror go: the policy does not merge"},
		{"check warning", []string{"config", "check", "--config", warn}, exitOK, "ok: ",
			warn + `:3:7: warning: repository.tls is "off"`},
		{"show defaults", []string{"config", "show"}, exitOK, "policy.cooldown", "no config file, using the built-in"},
		{"show file", []string{"config", "show", "--config", valid}, exitOK, `mirrors.npmjs.type`, ""},
		{"show findings", []string{"config", "show", "--config", invalid}, exitFail, "", ":3:1: unknown key."},
		{"show extra argument", []string{"config", "show", "x"}, exitUsage, "", "unexpected argument"},
		{"init extra argument", []string{"config", "init", "x"}, exitUsage, "", "unexpected argument"},
		{"init stdout", []string{"config", "init"}, exitOK, config.DefaultFile, ""},
		{"init exists", []string{"config", "init", "--output", valid}, exitFail, "", "exists. Choose another path"},
		{"init no folder", []string{"config", "init", "--output", filepath.Join(valid+".d", "m.toml")}, exitFail, "",
			"cannot write"},
	})
	t.Setenv(configEnv, valid)
	runCases(t, []cmdCase{
		{"check from the environment", []string{"config", "check"}, exitOK, "ok: " + valid, ""},
		{"flag before the environment", []string{"config", "check", "--config", invalid}, exitFail, "", "unknown key"},
	})
}

func TestConfigShowLines(t *testing.T) {
	t.Setenv(configEnv, "")
	p := writeFile(t, "mirror.toml", "version = 1\n[policy]\ncooldown = \"7d\"\n")
	stdout, _, code := call("config", "show", "--config", p)
	if code != exitOK {
		t.Fatalf("exit code %d", code)
	}
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		f := strings.Fields(line)
		want := "default"
		if f[0] == "version" || f[0] == "policy.cooldown" {
			want = "file"
		}
		if f[len(f)-1] != want {
			t.Errorf("line %q, want the source %s", line, want)
		}
	}
	if !strings.Contains(stdout, "\npolicy.cooldown ") || !strings.Contains(stdout, ` "7d" `) {
		t.Errorf("stdout lacks the cooldown of the file:\n%s", stdout)
	}
}

// TestConfigInitOutputChecks writes the default file, checks it, and compares it with the built-in defaults.
func TestConfigInitOutputChecks(t *testing.T) {
	t.Setenv(configEnv, "")
	p := filepath.Join(t.TempDir(), "mirror.toml")
	stdout, stderr, code := call("config", "init", "--output", p)
	if code != exitOK || stdout != p+"\n" || stderr != "" {
		t.Fatalf("init: %d %q %q", code, stdout, stderr)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	if stdout, stderr, code = call("config", "check", "--config", p, "--skip-secrets"); code != exitOK ||
		stdout != "ok: "+p+", version 1, 0 mirrors\n" || stderr != "" {
		t.Errorf("check: %d %q %q", code, stdout, stderr)
	}
	data := loadsToDefaults(t, p)
	if _, _, code := call("config", "init", "--output", p); code != exitFail {
		t.Errorf("init overwrote the file: exit code %d", code)
	}
	if again, _ := os.ReadFile(p); !bytes.Equal(again, data) {
		t.Errorf("init changed the file it refused to overwrite")
	}
}

// loadsToDefaults checks that the file at p has the values of the built-in defaults, and returns its content.
func loadsToDefaults(t *testing.T, p string) []byte {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s, err := config.Load(p, data)
	if err != nil {
		t.Fatal(err)
	}
	got, want := s.Lines(), config.Defaults().Lines()
	for i := range want {
		want[i].Source = got[i].Source
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the file of config init does not load to the defaults")
	}
	return data
}

func TestWriteNewRemovesTheFileOnFailure(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mirror.toml")
	failed := errors.New("disk full")
	err := writeNew(p, func(w io.Writer) error {
		_, _ = io.WriteString(w, "version = 1\n")
		return failed
	})
	if !errors.Is(err, failed) {
		t.Errorf("writeNew = %v, want the write error", err)
	}
	if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the half written file stays: %v", err)
	}
	if err := writeNew(p, func(io.Writer) error { return nil }); err != nil {
		t.Errorf("writeNew after the failure: %v", err)
	}
}

// TestConfigCheckReportsEveryFinding: one run of the check reports the findings of every step that can run, each
// with the file, the line, and the column, so an operator fixes the file in one pass.
func TestConfigCheckReportsEveryFinding(t *testing.T) {
	t.Setenv(configEnv, "")
	t.Setenv("MIRROR_TEST_UNSET_SECRET", "")
	deny := "[[mirrors.%s.policy.deny]]\npackage = \"github.com/!burnt!sushi/toml\"\nreason = \"encoded form\"\n"
	files := []struct {
		name, content string
		want          []string
	}{
		{"syntax.toml", "version = 1\na = \"\"\"x\ny = 1\n\"\"\"\n[log]\nlevel = 1.5\nformat = {}\n",
			[]string{":2:5: strings over several lines", ":6:9: floats are not supported", ":7:10: inline tables"}},
		{"keys.toml", "version = 1\n[policy]\ncooldwon = \"7d\"\n[log]\nlevel = \"loud\"\n[metrics]\nport = 0\n",
			[]string{":3:1: unknown key", ":5:9: log.level must be", ":7:8: metrics.port must be from 1 to 65535"}},
		{"steps.toml", "version = 1\n[user]\nweb_ui = false\n[admin]\nweb_ui = false\n[oidc]\n" +
			"issuer = \"https://login.example.com/\"\nclient_id = \"mirror\"\n" +
			"client_secret = \"env:MIRROR_TEST_UNSET_SECRET\"\n[oidc.role_map]\na = \"admin\"\n" +
			"[mirrors.a]\ntype = \"go\"\nupstream = \"https://proxy.golang.org/\"\n" + strings.ReplaceAll(deny, "%s", "a") +
			strings.ReplaceAll(strings.ReplaceAll(deny, "%s", "a"), "!burnt", "!other") +
			"[mirrors.b]\ntype = \"go\"\nupstream = \"https://proxy.golang.org/\"\n" + strings.ReplaceAll(deny, "%s", "b"),
			[]string{":9:17: oidc.client_secret: the environment variable", ":15:1: mirror a: the policy does not merge",
				":18:1: mirror a: name \"github.com/!other!sushi/toml\"", ":24:1: mirror b: the policy does not merge"}},
	}
	for _, f := range files {
		t.Run(f.name, func(t *testing.T) {
			p := writeFile(t, f.name, f.content)
			_, stderr, code := call("config", "check", "--config", p)
			lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
			if code != exitFail || len(lines) != len(f.want) {
				t.Fatalf("exit code %d, %d findings, want 1 and %d:\n%s", code, len(lines), len(f.want), stderr)
			}
			for i, want := range f.want {
				if !strings.HasPrefix(lines[i], p+want) {
					t.Errorf("finding %d = %q, want it to start with %q", i+1, lines[i], p+want)
				}
			}
		})
	}
}

// TestStartWithoutAFileUsesTheDefaultFile: without a config file the start runs with the settings of the default
// file, which is the block of docs/use/config-reference.md that config init writes, and marks each as a default.
func TestStartWithoutAFileUsesTheDefaultFile(t *testing.T) {
	t.Chdir(t.TempDir())
	s, _, err := checkedSettings("")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkMetrics(s); err != nil {
		t.Fatal(err)
	}
	file, err := config.Load("mirror.toml", []byte(config.DefaultFile))
	if err != nil {
		t.Fatal(err)
	}
	got, want := s.Lines(), file.Lines()
	if len(got) != len(want) {
		t.Fatalf("%d settings without a file, %d from the default file", len(got), len(want))
	}
	for i := range got {
		if got[i].Source != "default" {
			t.Errorf("%s comes from %q without a file", got[i].Key, got[i].Source)
		}
		want[i].Source = got[i].Source
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the start without a file differs from the default file:\n%v\n%v", got, want)
	}
}

func TestQuotedValue(t *testing.T) {
	for _, c := range []struct {
		line, want string
		version    bool
	}{
		{`mirror a: name "x/y": bad`, "x/y", false},
		{`mirror a: version "1.*": bad`, "1.*", true},
		{`version "1" of name "x"`, "1", true},
		{`name "a\"b" and version "2"`, `a"b`, false},
		{`mirror a: no merge`, "", false},
		{`name "not closed`, "", false},
	} {
		if got, version := quotedValue(c.line); got != c.want || version != c.version {
			t.Errorf("quotedValue(%q) = %q, %v, want %q, %v", c.line, got, version, c.want, c.version)
		}
	}
}
