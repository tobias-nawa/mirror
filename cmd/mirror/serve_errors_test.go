// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// serveOnce starts and stops mirror with the config at path, on ports the system picks, with the upstream clients
// of the command, and returns the exit code and stderr.
func serveOnce(t *testing.T, path string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr syncBuffer
	code := serve(ctx, path, &stderr, startOptions{anyPort: true})
	return code, stderr.String()
}

func TestServeFlags(t *testing.T) {
	runCases(t, []cmdCase{
		{name: "help", args: []string{"serve", "-h"}, wantCode: exitOK, wantStderr: "-config path"},
		{name: "unknown flag", args: []string{"serve", "--port", "1"}, wantCode: exitUsage,
			wantStderr: "flag provided but not defined"},
		{name: "argument", args: []string{"serve", "mirror.toml"}, wantCode: exitUsage,
			wantStderr: "unexpected argument"},
		{name: "missing file", args: []string{"serve", "--config", filepath.Join(t.TempDir(), "none.toml")},
			wantCode: exitFail, wantStderr: "cannot read the config file"},
	})
}

func TestServeRefusesToStart(t *testing.T) {
	tests := []struct {
		name  string
		extra string
		prep  func(t *testing.T, root string)
		want  string
	}{
		{name: "unknown key", extra: "\n[policy]\ncooldwon = \"7d\"\n", want: "mirror.toml:18:1: unknown key"},
		{name: "metrics port", extra: "\n[metrics]\nenabled = true\n", want: "metrics.enabled is true"},
		{name: "database without key", prep: func(t *testing.T, root string) {
			writeAt(t, filepath.Join(root, "data", "db", "mirror.db"), "")
		}, want: "database.key_file: the database exists"},
		{name: "package type without adapter", extra: "\n[mirrors.images]\ntype = \"oci\"\n" +
			"upstream = \"https://registry.example/\"\n", want: "no adapter for package type"},
		{name: "damaged node id", prep: func(t *testing.T, root string) {
			writeAt(t, filepath.Join(root, "data", "db", nodeIDFile), "Not An Id\n")
		}, want: "does not hold a node id"},
		{name: "upstream CA file without certificate", extra: "upstream_private_host = \"registry.example\"\n" +
			"upstream_private_host_reason = \"test\"\nupstream_private_host_owner = \"test\"\n" +
			"upstream_ca_file = \"{root}/ca.pem\"\n",
			prep: func(t *testing.T, root string) { writeAt(t, filepath.Join(root, "ca.pem"), "no PEM") },
			want: "upstream_ca_file holds no certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			if tt.prep != nil {
				tt.prep(t, root)
			}
			extra := strings.ReplaceAll(tt.extra, "{root}", filepath.ToSlash(root))
			code, stderr := serveOnce(t, testConfig(t, root, extra))
			if code != exitFail || !strings.Contains(stderr, tt.want) {
				t.Errorf("exit code %d, stderr:\n%s\nwant 1 and %q", code, stderr, tt.want)
			}
		})
	}
}

// writeAt writes a private file and its private folders, as mirror creates them, so the start does not refuse
// their rights on Windows.
func writeAt(t *testing.T, path, content string) {
	t.Helper()
	if err := fileperm.MkdirAll(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	f, err := fileperm.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(content)
	if err = errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
}

func TestServeRefusesAPortInUse(t *testing.T) {
	r := startServe(t, testConfig(t, t.TempDir(), ""), newFakeRegistry(t))
	used := strconv.Itoa(int(r.n.servers[0].srv.Addrs()[0].Port()))
	path := testConfig(t, t.TempDir(), "\n[repository]\nport = "+used+"\n\n[user]\nweb_ui = false\napi = false\n\n"+
		"[admin]\nweb_ui = false\napi = false\n")
	var stderr syncBuffer
	code := serve(context.Background(), path, &stderr, startOptions{feed: notListed{}})
	if code != exitFail || !strings.Contains(stderr.String(), "port repository") {
		t.Errorf("exit code %d, stderr:\n%s\nwant 1 and the port", code, stderr.String())
	}
}

func TestServeTLSModes(t *testing.T) {
	// The CA of a first start is a certificate and key pair that the second start uses as the operator's.
	first := t.TempDir()
	if code, stderr := serveOnce(t, testConfig(t, first, "")); code != exitOK {
		t.Fatalf("first start: %d\n%s", code, stderr)
	}
	ca := filepath.ToSlash(filepath.Join(first, "data", "ca"))
	tests := []struct {
		name, port, want string
	}{
		{"certificate", "tls = \"certificate\"\ntls_cert_file = \"" + ca + "/ca.crt\"\ntls_key_file = \"" + ca +
			"/ca.key\"\n", "tls=certificate"},
		{"proxy", "tls = \"proxy\"\ntrusted_proxies = [\"192.0.2.5\"]\n", "tls=proxy"},
		{"off", "tls = \"off\"\n", "port serves plain HTTP"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stderr := serveOnce(t, testConfig(t, t.TempDir(), "\n[user]\n"+tt.port))
			if code != exitOK || !strings.Contains(stderr, tt.want) {
				t.Errorf("exit code %d, stderr:\n%s\nwant 0 and %q", code, stderr, tt.want)
			}
		})
	}
}

func TestServeWithoutPorts(t *testing.T) {
	path := testConfig(t, t.TempDir(), "\n[user]\nweb_ui = false\napi = false\n\n[admin]\nweb_ui = false\napi = false\n"+
		"\n[log]\nformat = \"json\"\nlevel = \"debug\"\n")
	code, stderr := serveOnce(t, path)
	if code != exitOK || strings.Count(stderr, `"msg":"port is off`) != 2 {
		t.Errorf("exit code %d, stderr:\n%s\nwant 0 and two ports off", code, stderr)
	}
}
