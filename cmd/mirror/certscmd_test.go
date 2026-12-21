// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/certs"
)

// newCAConfig writes a config file whose socket folder has no running mirror, with extra keys.
func newCAConfig(t *testing.T, extra string) (path, caDir string) {
	t.Helper()
	root := t.TempDir()
	host := fmt.Sprintf("\n[host]\nsocket_dir = %q\n", filepath.ToSlash(socketDir(t)))
	return testConfig(t, root, extra+host), filepath.Join(root, "data", "ca")
}

func TestCertsNewCA(t *testing.T) {
	path, caDir := newCAConfig(t, "")
	old, err := certs.LoadOrCreate(caDir, []string{"localhost"}, certs.Options{})
	if err != nil {
		t.Fatal(err)
	}
	next := strings.Replace(readText(t, path), "[tls]\n", "[tls]\nnames = [\"mirror.test\"]\n", 1)
	if err := os.WriteFile(path, []byte(next), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"certs", "new-ca", "--config", path, "--yes"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("new-ca = %d:\n%s\n%s", code, &stdout, &stderr)
	}
	ca, err := certs.Load(caDir, certs.Options{})
	if err != nil || ca.Fingerprint() == old.Fingerprint() {
		t.Fatalf("no new CA: %v", err)
	}
	for _, want := range []string{"created a new CA for mirror.test\n", "SHA-256 fingerprint: " + ca.Fingerprint(),
		"old CA files: " + filepath.Join(caDir, "old-")} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, &stdout)
		}
	}
	if !strings.Contains(stderr.String(), "Every client must trust the new ca.crt") {
		t.Errorf("no warning:\n%s", &stderr)
	}
	if _, err := ca.NewServer([]string{"mirror.test"}); err != nil {
		t.Errorf("the new CA does not sign for the new name: %v", err)
	}
}

func TestCertsNewCAConfirmation(t *testing.T) {
	cases := []struct {
		name     string
		answer   string
		terminal bool
		code     int
		want     string
	}{
		{"yes on the terminal", "y\n", true, exitOK, "Create a new CA? [y/N]"},
		{"no on the terminal", "n\n", true, exitFail, "canceled; nothing changed"},
		{"no terminal", "", false, exitFail, "no terminal to ask; pass --yes"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			answerIn = func() (io.Reader, bool) { return strings.NewReader(c.answer), c.terminal }
			t.Cleanup(func() { answerIn = stdinTerminal })
			path, caDir := newCAConfig(t, "")
			var stdout, stderr bytes.Buffer
			code := run([]string{"certs", "new-ca", "--config", path}, &stdout, &stderr)
			if code != c.code || !strings.Contains(stderr.String(), c.want) {
				t.Errorf("new-ca = %d:\n%s\n%s", code, &stdout, &stderr)
			}
			_, err := certs.Load(caDir, certs.Options{})
			if (err == nil) != (c.code == exitOK) {
				t.Errorf("a CA exists: %v", err == nil)
			}
		})
	}
}

func TestCertsNewCARefusesWhileRunning(t *testing.T) {
	r, path, _ := reloadMirror(t, "")
	before := r.n.ca.Fingerprint()
	var stdout, stderr bytes.Buffer
	code := run([]string{"certs", "new-ca", "--config", path, "--yes"}, &stdout, &stderr)
	if code != exitFail || !strings.Contains(stderr.String(), "mirror is running; stop it") {
		t.Errorf("new-ca with mirror running = %d:\n%s\n%s", code, &stdout, &stderr)
	}
	r.stop()
	stderr.Reset()
	if code := run([]string{"certs", "new-ca", "--config", path, "--yes"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("new-ca after the stop = %d: %s", code, &stderr)
	}
	if strings.Contains(stdout.String(), before) {
		t.Error("the CA did not change")
	}
}

func TestCertsCommandErrors(t *testing.T) {
	path, _ := newCAConfig(t, "")
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	badCA, _ := newCAConfig(t, "")
	text := strings.Replace(readText(t, badCA), "[tls]\n", fmt.Sprintf("[tls]\nca_dir = %q\n", filepath.ToSlash(file)), 1)
	text = strings.Replace(text, "ca_dir = \""+filepath.ToSlash(filepath.Join(filepath.Dir(badCA), "data"))+"/ca\"\n", "", 1)
	if err := os.WriteFile(badCA, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	noSocket, _ := newCAConfig(t, "")
	text = strings.Replace(readText(t, noSocket), "socket_dir = ", "socket_dir = \""+filepath.ToSlash(file)+"\"\n# ", 1)
	if err := os.WriteFile(noSocket, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no command", []string{"certs"}, exitUsage, "Usage: mirror certs"},
		{"unknown command", []string{"certs", "renew"}, exitUsage, `unknown command "renew"`},
		{"bad flag", []string{"certs", "new-ca", "--nope"}, exitUsage, "mirror certs new-ca"},
		{"argument", []string{"certs", "new-ca", "mirror.toml"}, exitUsage, "unexpected argument"},
		{"missing config file", []string{"certs", "new-ca", "--config", path + ".missing"}, exitFail, ".missing"},
		{"CA folder is a file", []string{"certs", "new-ca", "--config", badCA, "--yes"}, exitFail, "CA folder"},
	}
	// Windows has no socket folder: the named pipe of mirror is found or not.
	if runtime.GOOS != "windows" {
		cases = append(cases, struct {
			name string
			args []string
			code int
			want string
		}{"socket folder is a file", []string{"certs", "new-ca", "--config", noSocket, "--yes"}, exitFail,
			"cannot tell whether mirror is running"})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(c.args, &stdout, &stderr); code != c.code || !strings.Contains(stderr.String(), c.want) {
				t.Errorf("%v = %d:\n%s\n%s", c.args, code, &stdout, &stderr)
			}
		})
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"certs", "help"}, &stdout, &stderr); code != exitOK || !strings.Contains(stdout.String(), "new-ca") {
		t.Errorf("certs help = %d: %s", code, &stdout)
	}
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
