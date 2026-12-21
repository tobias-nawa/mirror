// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package scripts

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// shellCopy returns the text of a copy of install.sh that points at a fake release of v1.2.3 for this system.
func shellCopy(t *testing.T) (*release, []byte) {
	t.Helper()
	needSSHKeygen(t)
	s, k, r := scriptForSystem(), newKeys(t), newRelease(t)
	latest(r, k, fakeMirror(t))
	data, err := os.ReadFile(copyScript(t, s, t.TempDir(), testEdits(s, r, k)))
	if err != nil {
		t.Fatal(err)
	}
	return r, data
}

// TestPipedScriptInstalls runs the script the way the README shows, as `curl ... | sh`. The text after the last line
// stands for the rest of a pipe: the binary must not be able to read it.
func TestPipedScriptInstalls(t *testing.T) {
	_, data := shellCopy(t)
	piped := append(data, bytes.Repeat([]byte("# the rest of the pipe\n"), 4096)...)
	res := start(t, shells()[0], invocation{piped: piped, args: append(userArgs(), "--yes")})
	want := installCalls("--apply --yes")
	if res.code != 0 || !slices.Equal(res.calls, want) || len(res.tmp) != 0 {
		t.Fatalf("piped install = %d, calls %q, want %q, tmp %d:\n%s", res.code, res.calls, want, len(res.tmp),
			res.output)
	}
	if n, err := os.ReadFile(res.log + ".stdin"); err == nil {
		t.Errorf("mirror install could read %s bytes of the piped script", n)
	}
}

// TestTruncatedScriptRunsNothing pipes a script whose download stopped halfway into sh. A shell runs a piped script
// as it reads it, so a cut-off script must run no part of the install.
func TestTruncatedScriptRunsNothing(t *testing.T) {
	r, data := shellCopy(t)
	cut := bytes.Index(data, []byte("Apply these changes"))
	if cut < 0 {
		t.Fatal("install.sh has no line that asks to apply the changes")
	}
	cut = bytes.LastIndexByte(data[:cut], '\n') + 1
	res := start(t, shells()[0], invocation{piped: data[:cut], args: append(userArgs(), "--yes")})
	if len(res.calls) != 0 || len(r.requests()) != 0 || len(res.tmp) != 0 {
		t.Fatalf("a truncated script ran: calls %q, requests %q, tmp %d:\n%s", res.calls, r.requests(),
			len(res.tmp), res.output)
	}
}

// TestRosettaShellGetsTheNativeBinary fakes macOS on Apple silicon, where a shell under Rosetta 2 sees x86_64 from
// uname and sysctl.proc_translated tells the truth.
func TestRosettaShellGetsTheNativeBinary(t *testing.T) {
	needSSHKeygen(t)
	s, k, bin := scriptForSystem(), newKeys(t), fakeMirror(t)
	for _, c := range []struct{ translated, want string }{{"1", "darwin_arm64"}, {"0", "darwin_amd64"}} {
		t.Run("proc_translated "+c.translated, func(t *testing.T) {
			r := newRelease(t)
			r.publishAs(k, "latest/download", "v1.2.3", bin, "mirror_v1.2.3_darwin_amd64",
				"mirror_v1.2.3_darwin_arm64")
			tools := t.TempDir()
			writeTool(t, tools, "uname", "case $1 in -s) echo Darwin ;; -m) echo x86_64 ;; esac")
			writeTool(t, tools, "sysctl", "echo "+c.translated)
			path := copyScript(t, s, t.TempDir(), testEdits(s, r, k))
			res := start(t, shells()[0], invocation{path: path, args: []string{"--user", "--yes"},
				env: []string{"PATH=" + tools + string(os.PathListSeparator) + os.Getenv("PATH")}})
			got := r.requests()
			if res.code != 0 || len(got) == 0 || !strings.HasSuffix(got[len(got)-1], c.want) {
				t.Fatalf("install = %d, requests %q, want the binary %s:\n%s", res.code, got, c.want, res.output)
			}
		})
	}
}

func writeTool(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}

// TestNoexecTempFolderNamesTMPDIR stands in for a temporary folder mounted noexec, where the shell cannot start the
// binary and exits with code 126 (POSIX, Shell Command Language, 2.8.2).
func TestNoexecTempFolderNamesTMPDIR(t *testing.T) {
	_, data := shellCopy(t)
	path := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	res := start(t, shells()[0], invocation{path: path, args: append(userArgs(), "--yes"),
		env: []string{"FAKE_MIRROR_EXIT=126"}})
	if res.code == 0 || !strings.Contains(res.output, "TMPDIR") || !slices.Equal(res.calls, installCalls()) ||
		len(res.tmp) != 0 {
		t.Fatalf("install = %d, calls %q, tmp %d:\n%s", res.code, res.calls, len(res.tmp), res.output)
	}
}

// oldCurl puts a curl first on the PATH that drops --max-filesize, as curl before 8.4.0 ignores it when the server
// sends no size, and returns the variable for the script.
func oldCurl(t *testing.T) []string {
	t.Helper()
	real, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl is missing")
	}
	tools := t.TempDir()
	writeTool(t, tools, "curl", `skip=
for a; do
    shift
    if [ -n "$skip" ]; then skip=; continue; fi
    if [ "$a" = --max-filesize ]; then skip=1; continue; fi
    set -- "$@" "$a"
done
exec '`+real+`' "$@"`)
	return []string{"PATH=" + tools + string(os.PathListSeparator) + os.Getenv("PATH")}
}

// TestCurlVersion fakes the version that curl reports: the script needs 7.63.0 for -w %{stderr}.
func TestCurlVersion(t *testing.T) {
	needSSHKeygen(t)
	real, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl is missing")
	}
	s, k, bin := scriptForSystem(), newKeys(t), fakeMirror(t)
	for _, c := range []struct{ version, want string }{
		{"7.61.1", "curl 7.61.1 is older than 7.63.0"},
		{"6.99.0", "older than 7.63.0"},
		{"x", "older than 7.63.0"},
		{"7.63.0", "matches the release manifest"},
		{"8.0.0", "matches the release manifest"},
	} {
		t.Run(c.version, func(t *testing.T) {
			r := newRelease(t)
			latest(r, k, bin)
			tools := t.TempDir()
			writeTool(t, tools, "curl", `if [ "$1" = --version ]; then echo "curl `+c.version+` (fake)"; exit 0; fi
exec '`+real+`' "$@"`)
			res := start(t, shells()[0], invocation{path: copyScript(t, s, t.TempDir(), testEdits(s, r, k)),
				args: []string{"--user", "--yes"}, env: []string{"PATH=" + tools + string(os.PathListSeparator) + os.Getenv("PATH")}})
			if !strings.Contains(res.output, c.want) {
				t.Fatalf("install = %d, want %q:\n%s", res.code, c.want, res.output)
			}
		})
	}
}
