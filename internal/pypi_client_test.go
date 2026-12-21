// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
)

// pyClientTimeout bounds one run of pip or uv. Every request goes to a server in this process; the limit only ends
// a run that hangs.
const pyClientTimeout = 2 * time.Minute

// wheelWorld is pypiWorld with wheels that pip installs: a module and the dist-info files of the wheel format
// (https://packaging.python.org/en/latest/specifications/binary-distribution-format/).
type wheelWorld struct{ pypiWorld }

func (wheelWorld) filename(pkg, version string) string {
	return pkg + "-" + version + "-py3-none-any.whl"
}

func (w wheelWorld) file(pkg, version string) string {
	return "files/" + pkg + "/" + w.filename(pkg, version)
}

func (w wheelWorld) source(pkg, version string) string {
	return "/packages/" + w.filename(pkg, version)
}

// content returns a wheel whose module holds seed, so two seeds give two hashes.
func (w wheelWorld) content(pkg, version, seed string) []byte {
	info := pkg + "-" + version + ".dist-info/"
	files := []struct{ name, body string }{
		{pkg + "/__init__.py", fmt.Sprintf("VERSION = %q\nSEED = %q\n", version, seed)},
		{info + "METADATA", "Metadata-Version: 2.1\nName: " + pkg + "\nVersion: " + version + "\n"},
		{info + "WHEEL", "Wheel-Version: 1.0\nGenerator: mirror-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"},
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var record strings.Builder
	for _, f := range files {
		sum := sha256.Sum256([]byte(f.body))
		fmt.Fprintf(&record, "%s,sha256=%s,%d\n", f.name, base64.RawURLEncoding.EncodeToString(sum[:]), len(f.body))
		zf, err := zw.Create(f.name)
		if err == nil {
			_, err = zf.Write([]byte(f.body))
		}
		if err != nil {
			panic(err)
		}
	}
	record.WriteString(info + "RECORD,,\n")
	zf, err := zw.Create(info + "RECORD")
	if err == nil {
		_, err = zf.Write([]byte(record.String()))
	}
	if err = errors.Join(err, zw.Close()); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func (w wheelWorld) publish(u *fakeUpstream, pkg string, rs []release) {
	files := make([]map[string]any, 0, len(rs))
	for _, r := range rs {
		files = append(files, pypiEntry(w.filename(pkg, r.version), u.URL+w.source(pkg, r.version), r.content,
			r.published))
		u.set(w.source(pkg, r.version), r.content, time.Time{})
	}
	doc, err := json.Marshal(map[string]any{"meta": map[string]string{"api-version": "1.1"}, "name": pkg,
		"files": files})
	if err != nil {
		panic(err)
	}
	u.set("/simple/"+pkg+"/", doc, time.Time{})
}

// pyClient runs pip or uv against a mirror. Every setting that could make it read a config file of the user, the
// home folder, a proxy, or the network is set once in env.
type pyClient struct {
	t      *testing.T
	python string
	// uv is the uv command, or empty for pip.
	uv    string
	env   []string
	root  string
	index string
	runs  int
}

// pyDropped are the variables of the parent that never reach the client, beside every name with a prefix of
// pyDroppedPrefixes: settings of the user and proxies.
var (
	pyDropped = []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
		"XDG_DATA_HOME", "VIRTUAL_ENV", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "REQUESTS_CA_BUNDLE",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "NETRC"}
	pyDroppedPrefixes = []string{"PIP_", "UV_", "PYTHON", "CONDA"}
)

// newPyClient returns a client whose only index is index. With uv empty it runs pip.
func newPyClient(t *testing.T, python, uv, index string) *pyClient {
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
	set := map[string]string{
		"HOME": home, "USERPROFILE": home, "APPDATA": dir("appdata"), "LOCALAPPDATA": dir("localappdata"),
		"XDG_CONFIG_HOME": dir("config"), "XDG_CACHE_HOME": dir("cache"), "XDG_DATA_HOME": dir("data"),
		"PIP_CONFIG_FILE": os.DevNull, "PIP_CACHE_DIR": dir("pipcache"), "PIP_NO_INPUT": "1",
		"PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_PROGRESS_BAR": "off",
		"PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
		"UV_CACHE_DIR": dir("uvcache"), "UV_NO_CONFIG": "1", "UV_PYTHON_DOWNLOADS": "never", "UV_NO_PROGRESS": "1",
		"NO_COLOR": "1",
	}
	c := &pyClient{t: t, python: python, uv: uv, root: root, index: index}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(k)
		if _, ok := set[up]; ok || dropped(up) {
			continue
		}
		c.env = append(c.env, kv)
	}
	for k, v := range set {
		c.env = append(c.env, k+"="+v)
	}
	return c
}

func dropped(name string) bool {
	for _, d := range pyDropped {
		if name == d {
			return true
		}
	}
	for _, p := range pyDroppedPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// install installs what into a new target folder and returns the folder, the output, and whether the run exited
// with 0. A run that cannot start or hangs ends the test.
func (c *pyClient) install(what string) (string, string, bool) {
	c.t.Helper()
	c.runs++
	target := filepath.Join(c.root, fmt.Sprintf("target-%d", c.runs))
	name, args := c.python, []string{"-m", "pip", "install", "--isolated", "--no-cache-dir", "--no-deps",
		"--only-binary", ":all:", "--index-url", c.index, "--target", target, what}
	if c.uv != "" {
		name, args = c.uv, []string{"pip", "install", "--no-cache", "--no-deps", "--python", c.python,
			"--index-url", c.index, "--target", target, what}
	}
	ctx, cancel := context.WithTimeout(c.t.Context(), pyClientTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env = c.root, c.env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return target, string(out), true
	case ctx.Err() != nil:
		c.t.Fatalf("install %s did not end in %v:\n%s", what, pyClientTimeout, out)
	case !errors.As(err, &exit):
		c.t.Fatalf("install %s: %v", what, err)
	}
	return target, string(out), false
}

// installed installs what and checks that the target holds pkg at version with the module of seed.
func (c *pyClient) installed(what, pkg, version, seed string) {
	c.t.Helper()
	target, out, ok := c.install(what)
	if !ok {
		c.t.Fatalf("install %s failed:\n%s", what, out)
	}
	if _, err := os.Stat(filepath.Join(target, pkg+"-"+version+".dist-info", "METADATA")); err != nil {
		c.t.Errorf("install %s did not install %s %s: %v\n%s", what, pkg, version, err, out)
	}
	mod, err := os.ReadFile(filepath.Join(target, pkg, "__init__.py"))
	if err != nil || !strings.Contains(string(mod), fmt.Sprintf("SEED = %q", seed)) {
		c.t.Errorf("the installed module of %s is not the upstream one: %v", pkg, err)
	}
}

// refused installs what and expects the run to fail.
func (c *pyClient) refused(what string) string {
	c.t.Helper()
	_, out, ok := c.install(what)
	if ok {
		c.t.Fatalf("install %s succeeded, want a refusal:\n%s", what, out)
	}
	return out
}

// pyCommands returns the python interpreter with pip, and uv when it is installed. The test skips without pip.
func pyCommands(t *testing.T) (python, uv string) {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			python = p
			break
		}
	}
	if python == "" {
		t.Skip("python is not installed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), pyClientTimeout)
	defer cancel()
	// --isolated keeps pip from reading the config files and PIP_ variables of the user.
	cmd := exec.CommandContext(ctx, python, "-m", "pip", "--isolated", "--version")
	if err := cmd.Run(); err != nil {
		t.Skip("pip is not installed for " + python)
	}
	uv, err := exec.LookPath("uv")
	if err != nil {
		uv = ""
	}
	return python, uv
}

// TestPyPIClientsThroughMirror installs wheels with the real pip, and with uv when it is installed, through a
// mirror started in the test with a fake index as its upstream. Each client gets the pull token as the password in
// the index URL, which both send to the host of the index and to its files on the same host.
func TestPyPIClientsThroughMirror(t *testing.T) {
	python, uv := pyCommands(t)
	clients := map[string]string{"pip": ""}
	if uv != "" {
		clients["uv"] = uv
	}
	for name, uvBin := range clients {
		t.Run(name, func(t *testing.T) {
			// The mirror needs the URL of the front for its file URLs, so the handler comes after the start.
			inner := &lateHandler{}
			front := httptest.NewServer(inner)
			t.Cleanup(front.Close)
			w := wheelWorld{pypiWorld{t}}
			e := newE2E(t, "pypi", w, func(s *config.Settings) { s.Repository.PublicURL = front.URL })
			inner.set(clientAddress(e.port.Config.Handler))
			base, err := url.Parse(front.URL + "/pypi/main/")
			if err != nil {
				t.Fatal(err)
			}
			base.User = url.UserPassword("ci", e.token)
			c := newPyClient(t, python, uvBin, base.String()+"simple/")
			t.Run("old served, young hidden and blocked", func(t *testing.T) { pyClientCooldown(t, e, c, w, base) })
			t.Run("changed hash blocked", func(t *testing.T) { pyClientChangedHash(t, e, c, w, base) })
		})
	}
}

func pyClientCooldown(t *testing.T, e *e2e, c *pyClient, w wheelWorld, base *url.URL) {
	c.t = t
	pkg := "demo"
	w.publish(e.up, pkg, []release{{"1.0.0", old, w.content(pkg, "1.0.0", "a"), false},
		{"1.1.0", young, w.content(pkg, "1.1.0", "b"), false}})
	c.installed(pkg, pkg, "1.0.0", "a")
	if out := c.refused(pkg + "==1.1.0"); !strings.Contains(out, "1.1.0") {
		t.Errorf("the refusal does not name the version:\n%s", out)
	}
	// The young file by its URL on the mirror, as a lock file with a direct reference would name it.
	if out := c.refused(base.String() + w.file(pkg, "1.1.0")); !strings.Contains(out, "403") {
		t.Errorf("the young file is not refused with 403:\n%s", out)
	}
	if n := e.up.count(w.source(pkg, "1.1.0")); n != 0 {
		t.Errorf("the young wheel was fetched %d times", n)
	}
	if !e.auditHas(audit.PackageServe, "ok", pkg) || !e.auditHas(audit.PackageBlock, "cooldown-active", pkg) {
		t.Error("the audit log misses the serve or the block")
	}
}

// pyClientChangedHash installs a wheel, then the index states other bytes with their hash for the same file, and
// the mirror, which lost its copy, fetches again. The new bytes differ from the hash record: the version leaves the
// list, the client resolves to the older one, and the file by its URL is blocked.
func pyClientChangedHash(t *testing.T, e *e2e, c *pyClient, w wheelWorld, base *url.URL) {
	c.t = t
	pkg := "swap"
	older := release{"0.9.0", old, w.content(pkg, "0.9.0", "a"), false}
	w.publish(e.up, pkg, []release{older, {"1.0.0", old, w.content(pkg, "1.0.0", "a"), false}})
	c.installed(pkg, pkg, "1.0.0", "a")
	e.removeBlobs()
	w.publish(e.up, pkg, []release{older, {"1.0.0", old, w.content(pkg, "1.0.0", "evil"), false}})
	c.installed(pkg, pkg, "0.9.0", "a")
	c.refused(pkg + "==1.0.0")
	if out := c.refused(base.String() + w.file(pkg, "1.0.0")); !strings.Contains(out, "403") {
		t.Errorf("the changed file is not refused with 403:\n%s", out)
	}
	if !e.auditHas(audit.PackageBlock, "hash-mismatch", pkg) {
		t.Error("the audit log has no block hash-mismatch")
	}
}
