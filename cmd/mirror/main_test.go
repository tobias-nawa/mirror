// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/installer"
	"github.com/tobias-nawa/mirror/internal/service"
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

// npmPackage is version 1.0.0 of one package in a scopedRegistry: the bytes served, the integrity the metadata
// states (or none), and the publish time.
type npmPackage struct {
	name, integrity string
	body            []byte
	published       time.Time
}

// tarball is the path of the file of p.
func (p npmPackage) tarball() string {
	return "/" + p.name + "/-/" + path.Base(p.name) + "-1.0.0.tgz"
}

// scopedRegistry is an npm registry at host with p.
func scopedRegistry(t *testing.T, host string, p npmPackage) *fakeRegistry {
	t.Helper()
	dist := map[string]any{"tarball": "https://" + host + p.tarball()}
	if p.integrity != "" {
		dist["integrity"] = p.integrity
	}
	doc, err := json.Marshal(map[string]any{"name": p.name,
		"versions": map[string]any{"1.0.0": map[string]any{"name": p.name, "version": "1.0.0", "dist": dist}},
		"time":     map[string]any{"1.0.0": p.published.UTC().Format("2006-01-02T15:04:05.000Z")}})
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeRegistry{files: map[string][]byte{"/" + p.name: doc, p.tarball(): p.body}}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, ok := r.files[req.URL.Path]
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(r.Close)
	return r
}

func npmIntegrity(b []byte) string {
	sum := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

// TestPrivateFilesStayWithTheirMirror is the dependency confusion of a private package: corp, a mirror with
// credentials, stores @corp/x 1.0.0; npmjs, a public mirror, lists the same name, version, and file. The public
// mirror never serves the private bytes: not with no hash, not with the hash of the private file over other bytes.
// With the same bytes from its own upstream, it serves its own download, which replaces the encrypted blob.
func TestPrivateFilesStayWithTheirMirror(t *testing.T) {
	setUpstreamToken(t)
	private := []byte("private bytes of corp x")
	cases := []struct {
		name      string
		body      []byte
		integrity string
		status    int
	}{
		{"no hash", []byte("attacker bytes"), "", http.StatusForbidden},
		{"hash of the private file", []byte("attacker bytes"), npmIntegrity(private), http.StatusBadGateway},
		{"the same public file", private, npmIntegrity(private), http.StatusOK},
		// The private record does not count for the public mirror: no hash-mismatch for its own file.
		{"another public file", []byte("public bytes"), npmIntegrity([]byte("public bytes")), http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			old := time.Now().Add(-30 * 24 * time.Hour)
			corp := scopedRegistry(t, "npm.corp.example", npmPackage{"@corp/x", npmIntegrity(private), private, old})
			public := scopedRegistry(t, "registry.example", npmPackage{"@corp/x", c.integrity, c.body, old})
			path := testConfig(t, root, pullWithoutToken+"\n[mirrors.corp]\ntype = \"npm\"\n"+
				"upstream = \"https://npm.corp.example/\"\n"+credentialsMirror+pullWithoutToken)
			r := startServe(t, path, public, func(o *startOptions) {
				o.upstreams = map[string]service.Doer{"npmjs": public.doer(), "corp": corp.doer()}
			})
			r.want(r.url("repository", "/npm/corp/@corp/x/-/x-1.0.0.tgz"), "", http.StatusOK, string(private))
			wantEncrypted(t, root, private)
			got, body := r.get(r.url("repository", "/npm/npmjs/@corp/x/-/x-1.0.0.tgz"), "")
			if got != c.status || got == http.StatusOK && body != string(c.body) ||
				!bytes.Equal(c.body, private) && strings.Contains(body, string(private)) {
				t.Fatalf("public mirror: %d %q, want %d", got, body, c.status)
			}
			r.want(r.url("repository", "/npm/corp/@corp/x/-/x-1.0.0.tgz"), "", http.StatusOK, string(private))
			if bytes.Equal(c.body, private) {
				samePublicFile(t, r, root, public, private)
			}
			r.stop()
		})
	}
}

// samePublicFile: the public download replaced the encrypted blob. Once the blob is encrypted again, the public
// record of the same bytes serves it without a download: the public upstream no longer has the file.
func samePublicFile(t *testing.T, r *running, root string, public *fakeRegistry, private []byte) {
	t.Helper()
	for _, b := range storedFiles(t, root, "blobs") {
		if string(b) != string(private) {
			t.Fatal("the public download did not replace the encrypted blob")
		}
	}
	removeStored(t, root)
	r.want(r.url("repository", "/npm/corp/@corp/x/-/x-1.0.0.tgz"), "", http.StatusOK, string(private))
	wantEncrypted(t, root, private)
	delete(public.files, "/@corp/x/-/x-1.0.0.tgz")
	r.want(r.url("repository", "/npm/npmjs/@corp/x/-/x-1.0.0.tgz"), "", http.StatusOK, string(private))
	wantEncrypted(t, root, private)
}

// removeStored deletes every blob under root.
func removeStored(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(filepath.Join(root, "data", "storage", "blobs"), func(p string, e fs.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() {
			return err
		}
		return os.Remove(p)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestPrivatePublishTimesStayWithTheirMirror: a private registry has acme-utils 1.0.0 from 2022, and the mirror with
// credentials pulls it first. Today an attacker publishes acme-utils 1.0.0 on the public registry. The public mirror
// decides by the time its own upstream states and holds the file back for the cooldown.
func TestPrivatePublishTimesStayWithTheirMirror(t *testing.T) {
	setUpstreamToken(t)
	root := t.TempDir()
	private, attack := []byte("acme utils of corp"), []byte("acme utils of an attacker")
	corp := scopedRegistry(t, "npm.corp.example", npmPackage{"acme-utils", npmIntegrity(private), private,
		time.Date(2022, 3, 1, 0, 0, 0, 0, time.UTC)})
	public := scopedRegistry(t, "registry.example", npmPackage{"acme-utils", npmIntegrity(attack), attack,
		time.Now().Add(-time.Hour)})
	path := testConfig(t, root, pullWithoutToken+"\n[mirrors.corp]\ntype = \"npm\"\n"+
		"upstream = \"https://npm.corp.example/\"\n"+credentialsMirror+pullWithoutToken)
	r := startServe(t, path, public, func(o *startOptions) {
		o.upstreams = map[string]service.Doer{"npmjs": public.doer(), "corp": corp.doer()}
	})
	defer r.stop()
	r.want(r.url("repository", "/npm/corp/acme-utils/-/acme-utils-1.0.0.tgz"), "", http.StatusOK, string(private))
	got, body := r.get(r.url("repository", "/npm/npmjs/acme-utils/-/acme-utils-1.0.0.tgz"), "")
	if got != http.StatusForbidden || !strings.Contains(body, "cooldown-active") {
		t.Fatalf("public mirror: %d %q, want a cooldown-active block", got, body)
	}
}

// TestPublicMirrorServesWhenTheBlobStaysEncrypted: when the plain download cannot replace the encrypted blob of the
// same content, as on Windows while a serve reads it, the public mirror serves the bytes it verified, and the blob
// stays as it is. A folder without write rights makes the rename fail here.
func TestPublicMirrorServesWhenTheBlobStaysEncrypted(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that refuses a rename by its mode")
	}
	setUpstreamToken(t)
	root := t.TempDir()
	body := []byte("acme utils, public and private")
	old := time.Now().Add(-30 * 24 * time.Hour)
	corp := scopedRegistry(t, "npm.corp.example", npmPackage{"acme-utils", npmIntegrity(body), body, old})
	public := scopedRegistry(t, "registry.example", npmPackage{"acme-utils", npmIntegrity(body), body, old})
	path := testConfig(t, root, pullWithoutToken+"\n[mirrors.corp]\ntype = \"npm\"\n"+
		"upstream = \"https://npm.corp.example/\"\n"+credentialsMirror+pullWithoutToken)
	r := startServe(t, path, public, func(o *startOptions) {
		o.upstreams = map[string]service.Doer{"npmjs": public.doer(), "corp": corp.doer()}
	})
	defer r.stop()
	r.want(r.url("repository", "/npm/corp/acme-utils/-/acme-utils-1.0.0.tgz"), "", http.StatusOK, string(body))
	wantEncrypted(t, root, body)
	shards, err := filepath.Glob(filepath.Join(root, "data", "storage", "blobs", "sha256", "*"))
	if err != nil || len(shards) != 1 {
		t.Fatalf("shard folders: %v %v", shards, err)
	}
	if err := os.Chmod(shards[0], 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(shards[0], 0o700) }()
	r.want(r.url("repository", "/npm/npmjs/acme-utils/-/acme-utils-1.0.0.tgz"), "", http.StatusOK, string(body))
	wantEncrypted(t, root, body)
	// The next request finds the public record of the bytes and serves the blob without a new download.
	delete(public.files, npmPackage{name: "acme-utils"}.tarball())
	r.want(r.url("repository", "/npm/npmjs/acme-utils/-/acme-utils-1.0.0.tgz"), "", http.StatusOK, string(body))
	wantEncrypted(t, root, body)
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
