// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package scripts tests the install scripts against a fake release server: install.sh on Linux and macOS,
// install.ps1 on Windows. Each test runs a copy of the script whose release key, release URL, and, where a case needs
// it, architecture are replaced; the shipped scripts have no switch for any of them.
package scripts

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// placeholder is the release key line of the shipped scripts until the release process sets the key.
const placeholder = `mirror-release namespaces="mirror-release" PLACEHOLDER-no-release-key-yet`

// script is the install script for the system that runs the test, with the lines a test replaces.
type script struct {
	path, signerLine, releasesLine, protoLine, archLine string
}

func scriptForSystem() script {
	if runtime.GOOS == "windows" {
		return script{
			path:         "install.ps1",
			signerLine:   "$releaseSigner = '" + placeholder + "'",
			releasesLine: "$releases = 'https://github.com/tobias-nawa/mirror/releases'",
			archLine: "$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } " +
				"else { $env:PROCESSOR_ARCHITECTURE }",
		}
	}
	return script{
		path:         "install.sh",
		signerLine:   "release_signer='" + placeholder + "'",
		releasesLine: "releases='https://github.com/tobias-nawa/mirror/releases'",
		protoLine:    "proto='=https'",
		archLine:     "arch=$(uname -m)",
	}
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

// testEdits point a copy at the fake release and its key.
func testEdits(s script, r *release, key releaseKey) []edit {
	edits := []edit{
		{s.signerLine, strings.Replace(s.signerLine, placeholder, key.signerLine(), 1)},
		{s.releasesLine, strings.Replace(s.releasesLine, "https://github.com/tobias-nawa/mirror", r.srv.URL, 1)},
	}
	if s.protoLine != "" {
		edits = append(edits, edit{s.protoLine, "proto='=http'"})
	}
	return edits
}

// result is what a run of a script left behind.
type result struct {
	code   int
	output string
	calls  []string // the arguments of each run of the fake mirror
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
	dir := t.TempDir()
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "calls.log")
	argv := append(append(append([]string(nil), sh.argv...), path), args...)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp, "TMP="+tmp, "TEMP="+tmp, "FAKE_MIRROR_LOG="+logPath)
	detach(cmd)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	r := result{output: out.String()}
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run %s: %v", path, err)
	}
	if data, err := os.ReadFile(logPath); err == nil {
		r.calls = strings.Split(strings.TrimSpace(string(data)), "\n")
	}
	if r.tmp, err = os.ReadDir(tmp); err != nil {
		t.Fatal(err)
	}
	return r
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
