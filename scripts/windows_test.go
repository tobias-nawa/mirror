// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestIexKeepsTheSessionClean runs the shipped script the way the README shows, `irm ... | iex`, which runs it in the
// session of the person. Its variables and functions must not stay behind in that session.
func TestIexKeepsTheSessionClean(t *testing.T) {
	path, err := filepath.Abs(scriptForSystem().path)
	if err != nil {
		t.Fatal(err)
	}
	command := "$s = Get-Content -Raw -LiteralPath '" + path + "'; " +
		"try { Invoke-Expression $s } catch { Write-Output $_.Exception.Message }; " +
		"if (Get-Variable releaseMain -ErrorAction SilentlyContinue) { 'left: variable' }; " +
		"if (Get-Command Stop-Install -ErrorAction SilentlyContinue) { 'left: function' }"
	forShells(t, func(t *testing.T, sh shell) {
		argv := append(append([]string(nil), sh.argv[:len(sh.argv)-1]...), "-Command", command)
		out, _ := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		if !strings.Contains(string(out), "holds no release key yet") || strings.Contains(string(out), "left:") {
			t.Fatalf("irm | iex left this in the session:\n%s", out)
		}
	})
}

// TestTempFolderIsPrivate checks the access list of the temporary folder while mirror install runs: only the
// current user, nothing inherited from the folder above.
func TestTempFolderIsPrivate(t *testing.T) {
	needSSHKeygen(t)
	s, k, r := scriptForSystem(), newKeys(t), newRelease(t)
	latest(r, k, fakeMirror(t))
	path := copyScript(t, s, t.TempDir(), testEdits(s, r, k))
	forShells(t, func(t *testing.T, sh shell) {
		res := runScript(t, sh, path, "--yes")
		acl, err := os.ReadFile(res.log + ".acl")
		if res.code != 0 || err != nil {
			t.Fatalf("install = %d, access list: %v:\n%s", res.code, err, res.output)
		}
		if strings.Contains(string(acl), "(I)") || strings.Count(string(acl), ":(") != 1 {
			t.Fatalf("the temporary folder is open to more than its owner:\n%s", acl)
		}
	})
}

// TestOldSSHKeygenFirstOnPath puts an ssh-keygen without -Y, as in older Windows 10 releases, first on the PATH. The
// script must pass over it to one that can check signatures.
func TestOldSSHKeygenFirstOnPath(t *testing.T) {
	needSSHKeygen(t)
	old := buildProgram(t, `package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "unknown option -- Y")
	os.Exit(1)
}
`)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh-keygen.exe"), old, 0o700); err != nil {
		t.Fatal(err)
	}
	s, k, r := scriptForSystem(), newKeys(t), newRelease(t)
	latest(r, k, fakeMirror(t))
	path := copyScript(t, s, t.TempDir(), testEdits(s, r, k))
	forShells(t, func(t *testing.T, sh shell) {
		res := start(t, sh, invocation{path: path, args: []string{"--yes"},
			env: []string{"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH")}})
		if res.code != 0 || len(res.calls) != 2 {
			t.Fatalf("install = %d, calls %q:\n%s", res.code, res.calls, res.output)
		}
	})
}

// oldCurl changes nothing on Windows: install.ps1 counts the bytes itself.
func oldCurl(*testing.T) []string { return nil }

// TestDownloadsNameTheInstaller checks the User-Agent of install.ps1, which .NET would otherwise leave out.
func TestDownloadsNameTheInstaller(t *testing.T) {
	needSSHKeygen(t)
	s, k, r := scriptForSystem(), newKeys(t), newRelease(t)
	latest(r, k, fakeMirror(t))
	path := copyScript(t, s, t.TempDir(), testEdits(s, r, k))
	forShells(t, func(t *testing.T, sh shell) {
		if res := runScript(t, sh, path, "--yes"); res.code != 0 {
			t.Fatalf("install = %d:\n%s", res.code, res.output)
		}
	})
	for _, a := range r.userAgents() {
		if a != "mirror-install" {
			t.Errorf("User-Agent %q, want mirror-install", a)
		}
	}
}
