// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package scripts tests the install scripts against a fake release server: install.sh on Linux and macOS,
// install.ps1 on Windows. Each test runs a copy of the script whose key lines, release URL, and, where a case needs
// it, architecture are replaced; the shipped scripts have no switch for any of them.
package scripts

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The key lines of the shipped scripts until the release process sets the keys.
const (
	mainPlaceholder  = `mirror-release namespaces="mirror-release" PLACEHOLDER-main-release-key`
	sparePlaceholder = `mirror-release namespaces="mirror-release" PLACEHOLDER-spare-release-key`
	stampPlaceholder = `mirror-release-timestamp namespaces="mirror-release-timestamp" PLACEHOLDER-timestamp-key`
)

// script is the install script for the system that runs the test, with the lines a test replaces: the key lines are
// the shipped ones with a placeholder; protoLine allows HTTPS only, and httpLine, its replacement, allows the plain
// HTTP of the fake release server.
type script struct {
	path, mainLine, spareLine, stampLine, releasesLine, protoLine, httpLine, archLine string
}

func scriptForSystem() script {
	if runtime.GOOS == "windows" {
		return script{
			path:         "install.ps1",
			mainLine:     "    $releaseMain = '" + mainPlaceholder + "'",
			spareLine:    "    $releaseSpare = '" + sparePlaceholder + "'",
			stampLine:    "    $releaseTimestamp = '" + stampPlaceholder + "'",
			releasesLine: "    $releases = 'https://github.com/tobias-nawa/mirror/releases'",
			protoLine:    "    $scheme = 'https'",
			httpLine:     "    $scheme = 'http'",
			archLine:     "    $arch = Get-Arch",
		}
	}
	return script{
		path:         "install.sh",
		mainLine:     "release_main='" + mainPlaceholder + "'",
		spareLine:    "release_spare='" + sparePlaceholder + "'",
		stampLine:    "release_timestamp='" + stampPlaceholder + "'",
		releasesLine: "releases='https://github.com/tobias-nawa/mirror/releases'",
		protoLine:    "proto='=https'",
		httpLine:     "proto='=http'",
		archLine:     "    arch=$(uname -m)",
	}
}

// keyLine is a key line of the script with the allowed_signers line in place of the placeholder.
func keyLine(line, placeholder, signers string) string {
	return strings.Replace(line, placeholder, signers, 1)
}

// edit is one replacement in a copy of the script.
type edit struct{ old, new string }

// copyScript writes a copy of the script with the edits to dir. An edit that matches no line fails the test, so a
// changed script cannot make a test pass by accident.
func copyScript(t *testing.T, s script, dir string, edits []edit) string {
	t.Helper()
	data, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, e := range edits {
		if strings.Count(text, e.old+"\n") != 1 {
			t.Fatalf("%s has not exactly one line %q", s.path, e.old)
		}
		text = strings.Replace(text, e.old+"\n", e.new+"\n", 1)
	}
	out := filepath.Join(dir, filepath.Base(s.path))
	if err := os.WriteFile(out, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

// testEdits point a copy at the fake release and its keys, and allow its plain HTTP.
func testEdits(s script, r *release, k keys) []edit {
	return append(httpsEdits(s, r, k), edit{s.protoLine, s.httpLine})
}

// httpsEdits point a copy at the fake release and its keys, and keep the HTTPS-only rule.
func httpsEdits(s script, r *release, k keys) []edit {
	return []edit{
		{s.mainLine, keyLine(s.mainLine, mainPlaceholder, k.main.signerLine(namespace))},
		{s.spareLine, keyLine(s.spareLine, sparePlaceholder, k.spare.signerLine(namespace))},
		{s.stampLine, keyLine(s.stampLine, stampPlaceholder, k.stamp.signerLine(stampNamespace))},
		{s.releasesLine, strings.Replace(s.releasesLine, "https://github.com/tobias-nawa/mirror", r.srv.URL, 1)},
	}
}

// result is what a run of a script left behind.
type result struct {
	code   int
	output string
	calls  []string // the arguments of each run of the fake mirror
	log    string   // the file of calls; the fake mirror writes more notes next to it
	tmp    []os.DirEntry
}

// shell runs a script: /bin/sh for install.sh; Windows PowerShell 5.1 and, where installed, PowerShell 7 for
// install.ps1, since a person may start the script in either.
type shell struct {
	name string
	argv []string
}

func shells() []shell {
	if runtime.GOOS != "windows" {
		return []shell{{"sh", []string{"/bin/sh"}}}
	}
	ps := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"}
	out := []shell{{"powershell", append([]string{"powershell.exe"}, ps...)}}
	if pwsh, err := exec.LookPath("pwsh"); err == nil {
		out = append(out, shell{"pwsh", append([]string{pwsh}, ps...)})
	}
	return out
}

// forShells runs f once per shell as a subtest.
func forShells(t *testing.T, f func(t *testing.T, sh shell)) {
	for _, sh := range shells() {
		t.Run(sh.name, func(t *testing.T) { f(t, sh) })
	}
}

// runScript runs the script at path with args in sh, with its own temporary folder and without a terminal.
func runScript(t *testing.T, sh shell, path string, args ...string) result {
	t.Helper()
	return start(t, sh, invocation{path: path, args: args})
}

// invocation says how a test starts a script: from the file at path, or, when piped is set, as the text on standard
// input, the way `curl ... | sh` does. env holds extra variables.
type invocation struct {
	path  string
	piped []byte
	args  []string
	env   []string
}

// start runs a script without a terminal, with its own temporary folder and home folder. The home folder holds a
// .curlrc that sends curl to a proxy that does not exist, so a download that reads it fails.
func start(t *testing.T, sh shell, inv invocation) result {
	t.Helper()
	dir := t.TempDir()
	tmp, home := filepath.Join(dir, "tmp"), filepath.Join(dir, "home")
	for _, d := range []string{tmp, home} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".curlrc"), []byte("proxy = \"http://127.0.0.1:9\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "calls.log")
	argv := append(append([]string(nil), sh.argv...), inv.path)
	if inv.piped != nil {
		argv = append(append([]string(nil), sh.argv...), "-s", "--")
	}
	argv = append(argv, inv.args...)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp, "TMP="+tmp, "TEMP="+tmp, "FAKE_MIRROR_LOG="+logPath)
	if runtime.GOOS != "windows" {
		cmd.Env = append(cmd.Env, "HOME="+home, "CURL_HOME="+home, "XDG_CONFIG_HOME="+home)
	}
	cmd.Env = append(cmd.Env, inv.env...)
	if inv.piped != nil {
		cmd.Stdin = bytes.NewReader(inv.piped)
	}
	detach(cmd)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	r := result{output: plain(out.String()), log: logPath}
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run %s: %v", sh.name, err)
	}
	if data, err := os.ReadFile(logPath); err == nil {
		r.calls = strings.Split(strings.TrimSpace(string(data)), "\n")
	}
	if r.tmp, err = os.ReadDir(tmp); err != nil {
		t.Fatal(err)
	}
	return r
}

// plain removes the color codes of PowerShell 7 and joins the lines it breaks an error message into at the width of
// the console ("text\n     | more"), so a test can look for a whole sentence.
func plain(out string) string {
	out = regexp.MustCompile(`\x1b\[[0-9;]*m`).ReplaceAllString(out, "")
	return regexp.MustCompile(`\r?\n *\| *`).ReplaceAllString(out, " ")
}

// needSSHKeygen skips the test where ssh-keygen cannot check signatures; the scripts stop there with an install hint.
func needSSHKeygen(t *testing.T) {
	t.Helper()
	path, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is missing on this machine; the scripts stop with an install hint")
	}
	out, _ := exec.Command(path, "-Y", "verify").CombinedOutput()
	if strings.Contains(string(out), "option") {
		t.Skip("ssh-keygen is older than OpenSSH 8.1; the scripts stop with an update hint")
	}
}
