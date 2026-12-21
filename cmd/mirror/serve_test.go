// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service"
)

// syncBuffer is the stderr of a running mirror: the servers log from their own goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// fakeRegistry is an npm registry with one package, demo: 1.0.0 published 30 days ago and 1.1.0 one day ago, past
// and inside the default cooldown of 3 days.
type fakeRegistry struct {
	*httptest.Server
	files map[string][]byte
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	r := &fakeRegistry{files: map[string][]byte{}}
	now := time.Now().UTC()
	versions, times := map[string]any{}, map[string]string{}
	for _, v := range []struct {
		version string
		age     time.Duration
	}{{"1.0.0", 30 * 24 * time.Hour}, {"1.1.0", 24 * time.Hour}} {
		body := []byte("tgz demo " + v.version)
		sum := sha512.Sum512(body)
		path := "/demo/-/demo-" + v.version + ".tgz"
		r.files[path] = body
		versions[v.version] = map[string]any{"name": "demo", "version": v.version, "dist": map[string]any{
			"tarball": "https://registry.example" + path, "integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:]),
		}}
		times[v.version] = now.Add(-v.age).Format("2006-01-02T15:04:05.000Z")
	}
	doc, err := json.Marshal(map[string]any{"name": "demo", "versions": versions, "time": times})
	if err != nil {
		t.Fatal(err)
	}
	r.files["/demo"] = doc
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

// doer sends a request for any host to the fake registry, as if it were registry.example.
func (r *fakeRegistry) doer() service.Doer {
	c, host := r.Client(), strings.TrimPrefix(r.URL, "http://")
	return doerFunc(func(req *http.Request) (*http.Response, error) {
		req.URL.Scheme, req.URL.Host = "http", host
		return c.Do(req)
	})
}

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

// notListed is feed data that lists no version, read an hour ago.
type notListed struct{}

func (notListed) Lookup(context.Context, string, string, string) (policy.Feed, error) {
	return policy.Feed{Status: policy.FeedNotListed, ReadAt: time.Now().Add(-time.Hour)}, nil
}

func (notListed) LastRead(context.Context) (time.Time, error) { return time.Now().Add(-time.Hour), nil }

// testConfig writes a config file whose data folder is root/data, with extra appended.
func testConfig(t *testing.T, root, extra string) string {
	t.Helper()
	data := filepath.ToSlash(filepath.Join(root, "data"))
	text := fmt.Sprintf(`version = 1

[storage]
dir = "%[1]s/storage"

[database]
path = "%[1]s/db/mirror.db"
key_file = "%[1]s/db/database.key"

[tls]
ca_dir = "%[1]s/ca"

[mirrors.npmjs]
type = "npm"
upstream = "https://registry.example/"
%[2]s`, data, extra)
	path := filepath.Join(root, "mirror.toml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// running is a mirror that serve runs in the background.
type running struct {
	t      *testing.T
	n      *node
	stderr *syncBuffer
	cancel context.CancelFunc
	code   chan int
	client *http.Client
}

// offline is the client of an OSV export that no test reaches.
type offline struct{}

func (offline) Do(*http.Request) (*http.Response, error) {
	return nil, errors.New("no export in this test")
}

// startServe runs serve with path until stop. edit changes the options, which have the feed notListed.
func startServe(t *testing.T, path string, up *fakeRegistry, edit ...func(*startOptions)) *running {
	t.Helper()
	r := &running{t: t, stderr: &syncBuffer{}, code: make(chan int, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	started := make(chan *node, 1)
	opts := startOptions{feed: notListed{}, upstreams: map[string]service.Doer{"npmjs": up.doer()}, anyPort: true,
		noLocal: true,
		started: func(n *node) { started <- n }, feedClient: offline{}}
	for _, e := range edit {
		e(&opts)
	}
	go func() { r.code <- serve(ctx, path, r.stderr, opts) }()
	select {
	case r.n = <-started:
	case code := <-r.code:
		cancel()
		t.Fatalf("serve ended with %d before it listened:\n%s", code, r.stderr)
	}
	t.Cleanup(func() { r.stop() })
	r.client = caClient(t, r.n)
	return r
}

// caClient returns a client that trusts the CA of n.
func caClient(t *testing.T, n *node) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(n.ca.CertificatePEM()) {
		t.Fatal("the CA certificate does not parse")
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

// stop ends serve and checks that it stopped cleanly. It runs once.
func (r *running) stop() {
	if r.cancel == nil {
		return
	}
	r.cancel()
	r.cancel = nil
	r.client.CloseIdleConnections()
	if code := <-r.code; code != exitOK {
		r.t.Errorf("serve exit code = %d, want 0:\n%s", code, r.stderr)
	}
}

// url returns the URL of path on the first address of a port.
func (r *running) url(name, path string) string {
	r.t.Helper()
	// A reload changes the servers.
	r.n.reloadMu.Lock()
	defer r.n.reloadMu.Unlock()
	for _, p := range r.n.servers {
		if p.name == name {
			return "https://" + p.srv.Addrs()[0].String() + path
		}
	}
	r.t.Fatalf("port %s is not open", name)
	return ""
}

// get sends a GET with the token as the password of Basic authentication, when it is set.
func (r *running) get(url, token string) (int, string) {
	r.t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	if token != "" {
		req.SetBasicAuth("ci", token)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		r.t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func (r *running) want(url, token string, status int, text string) string {
	r.t.Helper()
	got, body := r.get(url, token)
	if got != status || !strings.Contains(body, text) {
		r.t.Fatalf("GET %s = %d %q, want %d with %q", url, got, body, status, text)
	}
	return body
}

// pullToken creates a machine pull token for the mirror npmjs, as the operator on the host does.
func (r *running) pullToken() string {
	r.t.Helper()
	// An operator on the host, as the local socket names one: the account and the process.
	operator := auth.LocalActor("test").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
	tk, err := r.n.accounts.CreateToken(context.Background(), operator, auth.TokenRequest{
		Kind: auth.PullToken, Name: "ci", Machine: true, Mirrors: []string{"npmjs"}})
	if err != nil {
		r.t.Fatal(err)
	}
	return tk.Secret.Reveal()
}

func TestServeInstallsThroughTheRepositoryPort(t *testing.T) {
	root := t.TempDir()
	up := newFakeRegistry(t)
	path := testConfig(t, root, "")
	r := startServe(t, path, up)
	token := r.pullToken()

	body := r.want(r.url("repository", "/npm/npmjs/demo"), token, http.StatusOK, `"1.0.0"`)
	if strings.Contains(body, `"1.1.0"`) {
		t.Errorf("the package document lists the young version: %s", body)
	}
	if !strings.Contains(body, r.n.settings().RepositoryURL()+"/npm/npmjs/demo/-/demo-1.0.0.tgz") {
		t.Errorf("the tarball URL does not point to the repository port: %s", body)
	}
	tgz := r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), token, http.StatusOK, "")
	if tgz != string(up.files["/demo/-/demo-1.0.0.tgz"]) {
		t.Errorf("tarball = %q, want the upstream file", tgz)
	}
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.1.0.tgz"), token, http.StatusForbidden, "cooldown-active")
	r.want(r.url("repository", "/npm/npmjs/demo"), "", http.StatusUnauthorized, "")
	r.want(r.url("repository", "/livez"), "", http.StatusOK, "ok")
	r.want(r.url("repository", "/readyz"), "", http.StatusOK, "ok")
	r.want(r.url("user", "/readyz"), "", http.StatusOK, "ok")
	// The start page without a session leads to the login page, which says that no account exists yet.
	r.want(r.url("user", "/"), "", http.StatusOK, "no account exists yet")
	r.want(r.url("user", "/nothing"), "", http.StatusNotFound, "")
	// In setup mode every path of the admin web UI shows "Setup not done" until the setup wizard exists.
	r.want(r.url("admin", "/livez"), "", http.StatusServiceUnavailable, "no account exists yet")
	// Without a user, every API route answers setup-mode; the admin API is only on the admin port.
	r.want(r.url("user", "/api/v1/ca-certificate"), "", http.StatusServiceUnavailable, "setup-mode")
	r.want(r.url("admin", "/api/v1/status"), "", http.StatusServiceUnavailable, "setup-mode")
	r.want(r.url("user", "/api/v1/status"), "", http.StatusNotFound, "not-found")
	r.want(r.url("repository", "/api/v1/status"), "", http.StatusNotFound, "")

	first := snapshot(t, r)
	if !strings.Contains(r.stderr.String(), "created the certificate authority") {
		t.Errorf("the first start does not say that it created the CA:\n%s", r.stderr)
	}
	r.stop()

	// A second start reuses the key, the CA, and the node id, and the database keeps the token.
	r = startServe(t, path, up)
	if second := snapshot(t, r); second != first {
		t.Errorf("second start: %+v, want %+v", second, first)
	}
	if strings.Contains(r.stderr.String(), "created") {
		t.Errorf("the second start created something:\n%s", r.stderr)
	}
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), token, http.StatusOK, "tgz demo 1.0.0")
}

// state is what a second start must keep.
type state struct {
	key, fingerprint, nodeID string
}

func snapshot(t *testing.T, r *running) state {
	t.Helper()
	key, err := os.ReadFile(r.n.paths.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(r.n.paths.database), setupCodeFile)); err != nil {
		t.Errorf("no setup code without users: %v", err)
	}
	return state{key: string(key), fingerprint: r.n.ca.Fingerprint(), nodeID: r.n.nodeID}
}

// scopedRegistry is an npm registry at host with @corp/x 1.0.0, published 30 days ago: the bytes served, and the
// integrity the metadata states, or none.
func scopedRegistry(t *testing.T, host string, body []byte, integrity string) *fakeRegistry {
	t.Helper()
	dist := map[string]any{"tarball": "https://" + host + "/@corp/x/-/x-1.0.0.tgz"}
	if integrity != "" {
		dist["integrity"] = integrity
	}
	doc, err := json.Marshal(map[string]any{"name": "@corp/x",
		"versions": map[string]any{"1.0.0": map[string]any{"name": "@corp/x", "version": "1.0.0", "dist": dist}},
		"time":     map[string]any{"1.0.0": time.Now().UTC().Add(-30 * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")}})
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeRegistry{files: map[string][]byte{"/@corp/x": doc, "/@corp/x/-/x-1.0.0.tgz": body}}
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
			corp := scopedRegistry(t, "npm.corp.example", private, npmIntegrity(private))
			public := scopedRegistry(t, "registry.example", c.body, c.integrity)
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
				// The public record names the blob, and the blob is encrypted again: the public mirror treats it
				// as a miss and fetches its own copy.
				removeStored(t, root)
				r.want(r.url("repository", "/npm/corp/@corp/x/-/x-1.0.0.tgz"), "", http.StatusOK, string(private))
				wantEncrypted(t, root, private)
				r.want(r.url("repository", "/npm/npmjs/@corp/x/-/x-1.0.0.tgz"), "", http.StatusOK, string(private))
			}
			r.stop()
			if bytes.Equal(c.body, private) {
				for _, b := range storedFiles(t, root, "blobs") {
					if string(b) != string(private) {
						t.Fatal("the public download did not replace the encrypted blob")
					}
				}
			}
		})
	}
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
