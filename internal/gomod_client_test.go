// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// goClientTimeout bounds one run of the go command. Every request goes to a server in this process, so a run takes
// seconds; the limit only ends a run that hangs.
const goClientTimeout = 2 * time.Minute

// goClient runs the real go command against a mirror. Every setting that could make it read the home folder of the
// user, a go env file, or the network is set once in env, which every run uses.
type goClient struct {
	t   *testing.T
	bin string
	env []string
	// app is a main module that the runs work in.
	app string
	// modcache is GOMODCACHE.
	modcache string
}

// goClientEnv names the variables that newGoClient sets. Any variable of the parent with one of these names or a
// name that starts with GO, except GOROOT, is dropped, so a setting of the user such as GOFLAGS or GOPRIVATE never
// reaches the client.
var goClientEnv = []string{
	"GOPROXY", "GOSUMDB", "GONOSUMDB", "GOPRIVATE", "GONOPROXY", "GOINSECURE", "GOVCS", "GOFLAGS", "GOPATH",
	"GOMODCACHE", "GOCACHE", "GOENV", "GOTOOLCHAIN", "CGO_ENABLED", "HOME", "USERPROFILE",
	"APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
}

// newGoClient returns a client whose only module proxy is proxy and whose checksum database is sumdbKey at
// sumdbURL. Modules under private skip the checksum database, as the client setup of decision 0042 sets it.
func newGoClient(t *testing.T, bin, proxy, sumdbKey, sumdbURL, private string) *goClient {
	t.Helper()
	root := t.TempDir()
	dir := func(name string) string {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	home := dir("home")
	c := &goClient{t: t, bin: bin, app: dir("app"), modcache: filepath.Join(root, "gopath", "pkg", "mod")}
	set := map[string]string{
		"GOPROXY": proxy, "GOSUMDB": sumdbKey + " " + sumdbURL, "GONOSUMDB": private,
		"GOPRIVATE": "", "GONOPROXY": "", "GOINSECURE": "",
		// No module comes from a version control system: a path the mirror does not answer fails.
		"GOVCS": "*:off",
		// The module cache is read-only by default, and t.TempDir could not remove it.
		"GOFLAGS": "-modcacherw",
		"GOPATH":  dir("gopath"), "GOMODCACHE": c.modcache, "GOCACHE": dir("gocache"),
		"GOENV": "off", "GOTOOLCHAIN": "local", "CGO_ENABLED": "0",
		"HOME": home, "USERPROFILE": home, "APPDATA": dir("appdata"), "LOCALAPPDATA": dir("localappdata"),
		"XDG_CONFIG_HOME": dir("config"), "XDG_CACHE_HOME": dir("cache"),
	}
	drop := map[string]bool{}
	for _, k := range goClientEnv {
		drop[k] = true
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(k)
		if drop[up] || strings.HasPrefix(up, "GO") && up != "GOROOT" {
			continue
		}
		c.env = append(c.env, kv)
	}
	for _, k := range goClientEnv {
		c.env = append(c.env, k+"="+set[k])
	}
	mod := "module example.com/app\n\ngo 1.21\n"
	if err := os.WriteFile(filepath.Join(c.app, "go.mod"), []byte(mod), 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

// run runs the go command with args in the main module and returns its combined output and whether it exited
// with 0. A run that cannot start or hangs ends the test.
func (c *goClient) run(args ...string) (string, bool) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(c.t.Context(), goClientTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.bin, args...)
	cmd.Dir, cmd.Env = c.app, c.env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(out), true
	case ctx.Err() != nil:
		c.t.Fatalf("go %s did not end in %v:\n%s", strings.Join(args, " "), goClientTimeout, out)
	case !errors.As(err, &exit):
		c.t.Fatalf("go %s: %v", strings.Join(args, " "), err)
	}
	return string(out), false
}

// must runs the go command and ends the test when it fails.
func (c *goClient) must(args ...string) string {
	c.t.Helper()
	out, ok := c.run(args...)
	if !ok {
		c.t.Fatalf("go %s failed:\n%s", strings.Join(args, " "), out)
	}
	return out
}

// refused runs the go command, expects it to fail, and checks that it printed the reason code of the mirror.
func (c *goClient) refused(code string, args ...string) {
	c.t.Helper()
	out, ok := c.run(args...)
	if ok {
		c.t.Fatalf("go %s succeeded, want the block %s:\n%s", strings.Join(args, " "), code, out)
	}
	if !strings.Contains(out, code+":") {
		c.t.Errorf("go %s does not show the reason %s:\n%s", strings.Join(args, " "), code, out)
	}
}

// download runs go mod download for one module version and returns the path of the zip in the module cache.
func (c *goClient) download(module, version string) string {
	c.t.Helper()
	var got struct{ Path, Version, Zip, Error string }
	out := c.must("mod", "download", "-json", module+"@"+version)
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Error != "" {
		c.t.Fatalf("go mod download %s@%s: %v %s", module, version, err, out)
	}
	if got.Path != module || got.Version != version || !within(c.modcache, got.Zip) {
		c.t.Fatalf("go mod download %s@%s = %+v", module, version, got)
	}
	return got.Zip
}

// within reports whether the file path exists below dir. Both are resolved first: the temp folder of macOS is
// behind a symbolic link, and Windows can name it in its short form.
func within(dir, path string) bool {
	d, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	p, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(d, p)
	return err == nil && filepath.IsLocal(rel)
}

// lateHandler is the handler of a server that started before the handler existed. A request can come from another
// process, such as a client the test runs, which gives the race detector no order between the write of a plain
// variable and its read; the atomic pointer gives it one.
type lateHandler struct{ h atomic.Pointer[http.Handler] }

func (l *lateHandler) set(h http.Handler) { l.h.Store(&h) }

func (l *lateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := l.h.Load()
	if h == nil {
		http.Error(w, "the handler is not set yet", http.StatusServiceUnavailable)
		return
	}
	(*h).ServeHTTP(w, r)
}

// frontServer starts a test server for a handler that exists only after the server started, such as a mirror that
// needs the URL of the server, and returns the function that sets the handler. The server closes with the test.
func frontServer(t *testing.T) (*httptest.Server, func(http.Handler)) {
	t.Helper()
	h := &lateHandler{}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, h.set
}

// clientAddress is the front of the repository port that the server package adds: it names the address of the
// client to the core, which a pull without a token needs.
func clientAddress(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			http.Error(w, "no client address", http.StatusInternalServerError)
			return
		}
		next.ServeHTTP(w, r.WithContext(service.WithClientAddress(r.Context(), ap.Addr())))
	})
}

// TestGoClientThroughMirror installs Go modules with the real go command through a mirror started in the test, with
// a fake module proxy as its upstream and a checksum database that both the mirror and the go command check.
//
// The mirror serves pulls without a token: the go command refuses to send credentials over plain HTTP
// (cmd/go/internal/web/http.go, Go 1.27.5), and a test server with TLS needs a CA that the go command trusts, which
// SSL_CERT_FILE sets only on Unix systems other than macOS (https://pkg.go.dev/crypto/x509#SystemCertPool).
func TestGoClientThroughMirror(t *testing.T) {
	t.Parallel()
	bin, err := exec.LookPath("go")
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("the go command is not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	// The go command matches GONOSUMDB by path prefix (https://go.dev/ref/mod#private-modules); the mirror matches a
	// namespace by name, or by prefix with a trailing "*".
	const private = "example.com/corp"
	w, sumdb := newSumdbWorld(t)
	e := newE2E(t, "go", w, func(s *config.Settings) {
		s.Types["go"] = &config.TypeSettings{PrivateNamespaces: []string{private + "/*"}}
		m := s.Mirrors["main"]
		m.Policy.ServePrivateNamespaces = []string{private + "/*"}
		m.PullWithoutToken = true
		m.PullWithoutTokenReason = "the go command sends no credentials over plain HTTP"
		m.PullWithoutTokenOwner = "test"
	})
	front := httptest.NewServer(clientAddress(e.port.Config.Handler))
	t.Cleanup(front.Close)
	c := newGoClient(t, bin, front.URL+"/go/main", sumdb.vkey, sumdb.srv.URL, private)
	t.Run("old served, young hidden and blocked", func(t *testing.T) { goClientCooldown(t, e, c) })
	t.Run("changed hash blocked", func(t *testing.T) { goClientChangedHash(t, e, c, w) })
	t.Run("private module on first download", func(t *testing.T) {
		before := sumdb.requests.Load()
		goClientPrivate(t, e, c, private)
		if n := sumdb.requests.Load() - before; n != 0 {
			t.Errorf("%d requests to the checksum database for a private module", n)
		}
	})
}

func goClientCooldown(t *testing.T, e *e2e, c *goClient) {
	w := e.w
	pkg, v1, v2 := w.pkg("demo"), w.version("1.0.0"), w.version("1.1.0")
	c1 := w.content(pkg, v1, "a")
	w.publish(e.up, pkg, []release{{v1, old, c1, false}, {v2, young, w.content(pkg, v2, "b"), false}})
	c.t = t
	zip := c.download(pkg, v1)
	if got, err := os.ReadFile(zip); err != nil || string(got) != string(c1) {
		t.Errorf("the zip in the module cache differs from the upstream zip: %v", err)
	}
	// The go command keeps the newest tree head it verified (cmd/go/internal/modfetch/sumdb.go, Go 1.27.5): it checked
	// the module against the checksum database itself, as decision 0042 expects.
	if _, err := os.Stat(filepath.Join(filepath.Dir(c.modcache), "sumdb", "sum.test", "latest")); err != nil {
		t.Errorf("the go command did not check the checksum database: %v", err)
	}
	if out := c.must("list", "-m", "-versions", pkg); strings.TrimSpace(out) != pkg+" "+v1 {
		t.Errorf("go list -m -versions = %q, want only %s", out, v1)
	}
	c.must("get", pkg)
	gomod, err := os.ReadFile(filepath.Join(c.app, "go.mod"))
	if err != nil || !strings.Contains(string(gomod), pkg+" "+v1) {
		t.Errorf("go get wrote a go.mod without %s %s: %v\n%s", pkg, v1, err, gomod)
	}
	sum, err := os.ReadFile(filepath.Join(c.app, "go.sum"))
	if err != nil || !strings.Contains(string(sum), pkg+" "+v1+" h1:") {
		t.Errorf("go get wrote a go.sum without the hash of %s %s: %v", pkg, v1, err)
	}
	c.refused("cooldown-active", "mod", "download", pkg+"@"+v2)
	if n := e.up.count(w.source(pkg, v2)); n != 0 {
		t.Errorf("the young zip was fetched %d times", n)
	}
	if !e.auditHas(audit.PackageServe, "ok", pkg) || !e.auditHas(audit.PackageBlock, "cooldown-active", pkg) {
		t.Error("the audit log misses the serve or the block")
	}
}

// goClientChangedHash serves a module, then the upstream sends other bytes for the same version, and the mirror,
// which lost its copy, fetches again. While the checksum database still states the first hash, the bytes are a
// download-mismatch and are discarded. When a checksum database states the hash of the new bytes, they differ from
// the hash record and are blocked with hash-mismatch (docs/concepts/04-policy-model.md, check 4). A client with an
// empty module cache gets each refusal.
func goClientChangedHash(t *testing.T, e *e2e, c *goClient, w sumdbWorld) {
	pkg, v := w.pkg("swap"), w.version("1.0.0")
	w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "a"), false}})
	c.t = t
	c.download(pkg, v)
	e.removeBlobs()
	c.must("clean", "-modcache")
	// publish also writes the record of the new bytes to the records, which the database of the mirror has logged
	// already, so it keeps stating the first hash.
	w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "evil"), false}})
	c.refused("download-mismatch", "mod", "download", pkg+"@"+v)
	w.reader.cur.Store(newSumdbServer(t, w.sums).reader(t))
	c.refused("hash-mismatch", "mod", "download", pkg+"@"+v)
	if !e.auditHas(audit.PackageBlock, "hash-mismatch", pkg) {
		t.Error("the audit log has no block hash-mismatch")
	}
}

// goClientPrivate downloads a module under a private namespace. Neither the go command (GONOSUMDB) nor the mirror
// asks the checksum database for it; the hash of its first download becomes its hash record.
func goClientPrivate(t *testing.T, e *e2e, c *goClient, private string) {
	w := e.w
	pkg, v := private+"/lib", w.version("1.0.0")
	w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "a"), false}})
	c.t = t
	c.download(pkg, v)
	rec, err := e.st.HashRecord(context.Background(), store.HashKey{Type: "go", Package: pkg, Version: v,
		File: w.file(pkg, v)})
	if err != nil || rec.Source != store.FromFirstDownload {
		t.Errorf("hash record = %+v, %v; want one from the first download", rec, err)
	}
	if !e.auditHas(audit.PackageFirstDownload, "", pkg) {
		t.Error("the audit log has no first download")
	}
}
