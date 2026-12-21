// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/fileperm"
	"github.com/tobias-nawa/mirror/internal/releasefiles"
)

// serveOnce starts and stops mirror with the config at path, on ports the system picks, with the upstream clients
// of the command, and returns the exit code and stderr.
func serveOnce(t *testing.T, path string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr syncBuffer
	code := serve(ctx, path, &stderr, startOptions{anyPort: true, feedClient: offline{}, noLocal: true})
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
	code := serve(context.Background(), path, &stderr, startOptions{feed: notListed{}, noLocal: true})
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
		{"certificate", "tls = \"certificate\"\ntls_cert_file = \"" + ca + "/ca-issuer.crt\"\ntls_key_file = \"" + ca +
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

// TestServeNotReadyWithoutFeed: without feed data every version is blocked, so /readyz says not ready and a load
// balancer sends no client to this node. /livez still answers.
func TestServeNotReadyWithoutFeed(t *testing.T) {
	path := testConfig(t, t.TempDir(), "")
	ctx, cancel := context.WithCancel(context.Background())
	started, code := make(chan *node, 1), make(chan int, 1)
	var stderr syncBuffer
	go func() {
		code <- serve(ctx, path, &stderr, startOptions{anyPort: true, feedClient: offline{}, noLocal: true,
			started:      func(n *node) { started <- n },
			updateSource: releasefiles.Online{Client: offline{}, Base: releasefiles.BaseURL}})
	}()
	var n *node
	select {
	case n = <-started:
	case c := <-code:
		t.Fatalf("serve ended with %d:\n%s", c, stderr.String())
	}
	r := &running{t: t, n: n, stderr: &stderr, cancel: cancel, code: code, client: caClient(t, n)}
	defer r.stop()
	r.want(r.url("repository", "/readyz"), "", http.StatusServiceUnavailable, "not ready")
	r.want(r.url("user", "/readyz"), "", http.StatusServiceUnavailable, "not ready")
	r.want(r.url("repository", "/livez"), "", http.StatusOK, "ok")
}

// TestServeRefusesBrokenData: a data file or folder that cannot be used stops the start, and the start closes what
// it opened.
func TestServeRefusesBrokenData(t *testing.T) {
	tests := []struct {
		name string
		prep func(t *testing.T, data string)
		want string
	}{
		{"storage folder is a file", func(t *testing.T, data string) {
			writeAt(t, filepath.Join(data, "storage"), "")
		}, "storage"},
		{"key of another database", func(t *testing.T, data string) {
			other := t.TempDir()
			if _, err := ensureKey(filepath.Join(other, "x.db"), filepath.Join(data, "db", "database.key")); err != nil {
				t.Fatal(err)
			}
			writeAt(t, filepath.Join(data, "db", "mirror.db"), "not a database, longer than a header of 100 bytes "+
				strings.Repeat("x", 200))
		}, "mirror.db"},
		{"database folder is a file", func(t *testing.T, data string) {
			writeAt(t, filepath.Join(data, "db"), "")
		}, "cannot use database.key: " + filepath.Join("{data}", "db") + " is a file, not a folder"},
		{"CA folder is a file", func(t *testing.T, data string) {
			writeAt(t, filepath.Join(data, "ca"), "")
		}, "CA folder"},
		{"setup code is a folder", func(t *testing.T, data string) {
			writeAt(t, filepath.Join(data, "db", setupCodeFile, "x"), "")
		}, "remove the old setup code"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			tt.prep(t, filepath.Join(root, "data"))
			code, stderr := serveOnce(t, testConfig(t, root, ""))
			want := strings.ReplaceAll(tt.want, "{data}", filepath.Join(root, "data"))
			if code != exitFail || !strings.Contains(stderr, want) {
				t.Errorf("exit code %d, stderr:\n%s\nwant 1 and %q", code, stderr, want)
			}
		})
	}
}

// TestServeClosesOpenPortsOnFailure: a port that cannot be opened stops the start, and the ports that opened before
// it close again. 192.0.2.1 is a documentation address (RFC 5737) that no host has.
func TestServeClosesOpenPortsOnFailure(t *testing.T) {
	path := testConfig(t, t.TempDir(), "\n[user]\naddresses = [\"192.0.2.1\"]\n")
	code, stderr := serveOnce(t, path)
	if code != exitFail || !strings.Contains(stderr, "port user") || !strings.Contains(stderr, "port listens") {
		t.Errorf("exit code %d, stderr:\n%s\nwant 1 after the repository port opened", code, stderr)
	}
}

// TestServeWithoutConfigFile: without a config file mirror runs with the built-in defaults, below the working
// directory.
func TestServeWithoutConfigFile(t *testing.T) {
	t.Chdir(t.TempDir())
	code, stderr := serveOnce(t, "")
	if code != exitOK || !strings.Contains(stderr, "no config file, using the built-in defaults") {
		t.Errorf("exit code %d, stderr:\n%s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join("mirror-data", "mirror.db")); err != nil {
		t.Errorf("no database in mirror-data: %v", err)
	}
}
