// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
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

// npmClientTimeout bounds one run of npm. Every request goes to a server in this process; the limit only ends a run
// that hangs.
const npmClientTimeout = 2 * time.Minute

// tarballWorld is npmWorld with tarballs that npm installs: a gzip tar archive with package/package.json
// (https://docs.npmjs.com/cli/v11/configuring-npm/package-json), and a document with dist-tags.
type tarballWorld struct{ npmWorld }

// content returns a tarball whose index.js holds seed, so two seeds give two integrity values.
func (tarballWorld) content(pkg, version, seed string) []byte {
	manifest, err := json.Marshal(map[string]string{"name": pkg, "version": version, "main": "index.js"})
	if err != nil {
		panic(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct{ name, body string }{
		{"package/package.json", string(manifest)},
		{"package/index.js", fmt.Sprintf("module.exports = %q;\n", seed)},
	} {
		err = errors.Join(err, tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)),
			Typeflag: tar.TypeReg, ModTime: old}))
		_, werr := tw.Write([]byte(f.body))
		err = errors.Join(err, werr)
	}
	if err = errors.Join(err, tw.Close(), gz.Close()); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// publish writes the full document of pkg with dist-tags that point at the newest release, as the registry does.
func (w tarballWorld) publish(u *fakeUpstream, pkg string, rs []release) {
	versions := map[string]any{}
	times := map[string]string{"created": old.Format(time.RFC3339)}
	latest := ""
	for _, r := range rs {
		versions[r.version] = map[string]any{"name": pkg, "version": r.version, "dist": map[string]any{
			"tarball":   u.URL + w.source(pkg, r.version),
			"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sha512Sum(r.content)),
		}}
		times[r.version] = r.published.UTC().Format("2006-01-02T15:04:05.000Z")
		latest = r.version
		u.set(w.source(pkg, r.version), r.content, time.Time{})
	}
	doc, err := json.Marshal(map[string]any{"name": pkg, "versions": versions, "time": times,
		"dist-tags": map[string]string{"latest": latest}})
	if err != nil {
		panic(err)
	}
	u.set("/"+pkg, doc, time.Time{})
}

// npmClient runs the real npm against a mirror. Its config comes from environment variables and from the .npmrc of
// a project folder under t.TempDir(), in the form the client setup shows (docs/screens/client-setup.md).
type npmClient struct {
	t    *testing.T
	bin  string
	env  []string
	root string
	// npmrc is the text of the .npmrc of every project.
	npmrc string
	runs  int
}

// npmDropped are the variables of the parent that never reach npm, beside every name that starts with npm_ or NODE_:
// settings of the user and proxies.
var npmDropped = []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
	"XDG_DATA_HOME", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "PREFIX", "MIRROR_TOKEN"}

// newNPMClient returns a client whose registry is registry, with token as the bearer token for it.
func newNPMClient(t *testing.T, bin, registry, token string) *npmClient {
	t.Helper()
	root := t.TempDir()
	dir := func(name string) string {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	empty := func(name string) string {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	u, err := url.Parse(registry)
	if err != nil {
		t.Fatal(err)
	}
	home := dir("home")
	set := map[string]string{
		"HOME": home, "USERPROFILE": home, "APPDATA": dir("appdata"), "LOCALAPPDATA": dir("localappdata"),
		"XDG_CONFIG_HOME": dir("config"), "XDG_CACHE_HOME": dir("cache"), "XDG_DATA_HOME": dir("data"),
		"npm_config_userconfig": empty("userrc"), "npm_config_globalconfig": empty("globalrc"),
		"npm_config_cache": dir("npmcache"), "npm_config_prefix": dir("prefix"),
		"npm_config_update_notifier": "false", "npm_config_audit": "false", "npm_config_fund": "false",
		"npm_config_ignore_scripts": "true", "npm_config_prefer_online": "true", "npm_config_color": "false",
		"npm_config_progress": "false", "NO_UPDATE_NOTIFIER": "1", "MIRROR_TOKEN": token,
	}
	c := &npmClient{t: t, bin: bin, root: root,
		npmrc: "registry=" + registry + "\n//" + u.Host + u.Path + ":_authToken=${MIRROR_TOKEN}\n"}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(k)
		if strings.HasPrefix(up, "NPM_") || strings.HasPrefix(up, "NODE_") || npmDrops(up) {
			continue
		}
		c.env = append(c.env, kv)
	}
	for k, v := range set {
		c.env = append(c.env, k+"="+v)
	}
	return c
}

func npmDrops(name string) bool {
	for _, d := range npmDropped {
		if name == d {
			return true
		}
	}
	return false
}

// install runs npm install what in a new project and returns the project, the output, and whether the run exited
// with 0. A run that cannot start or hangs ends the test.
func (c *npmClient) install(what string) (string, string, bool) {
	c.t.Helper()
	c.runs++
	app := filepath.Join(c.root, fmt.Sprintf("app-%d", c.runs))
	err := errors.Join(os.MkdirAll(app, 0o700),
		os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"name":"app","version":"1.0.0","private":true}`),
			0o600),
		os.WriteFile(filepath.Join(app, ".npmrc"), []byte(c.npmrc), 0o600))
	if err != nil {
		c.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(c.t.Context(), npmClientTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.bin, "install", what)
	cmd.Dir, cmd.Env = app, c.env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return app, string(out), true
	case ctx.Err() != nil:
		c.t.Fatalf("npm install %s did not end in %v:\n%s", what, npmClientTimeout, out)
	case !errors.As(err, &exit):
		c.t.Fatalf("npm install %s: %v", what, err)
	}
	return app, string(out), false
}

// installed installs what and checks that node_modules holds pkg at version with the index.js of seed, and that
// the lock file records the integrity of the tarball.
func (c *npmClient) installed(what, pkg, version string, tarball []byte, seed string) {
	c.t.Helper()
	app, out, ok := c.install(what)
	if !ok {
		c.t.Fatalf("npm install %s failed:\n%s", what, out)
	}
	var manifest struct{ Version string }
	b, err := os.ReadFile(filepath.Join(app, "node_modules", pkg, "package.json"))
	if err == nil {
		err = json.Unmarshal(b, &manifest)
	}
	if err != nil || manifest.Version != version {
		c.t.Errorf("npm install %s installed %q, want %s: %v\n%s", what, manifest.Version, version, err, out)
	}
	index, err := os.ReadFile(filepath.Join(app, "node_modules", pkg, "index.js"))
	if err != nil || !strings.Contains(string(index), fmt.Sprintf("%q", seed)) {
		c.t.Errorf("the installed index.js of %s is not the upstream one: %v", pkg, err)
	}
	lock, err := os.ReadFile(filepath.Join(app, "package-lock.json"))
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(sha512Sum(tarball))
	if err != nil || !strings.Contains(string(lock), integrity) {
		c.t.Errorf("the lock file misses the integrity of %s %s: %v", pkg, version, err)
	}
}

// refused runs npm install what, expects it to fail, and returns the output.
func (c *npmClient) refused(what string) string {
	c.t.Helper()
	_, out, ok := c.install(what)
	if ok {
		c.t.Fatalf("npm install %s succeeded, want a refusal:\n%s", what, out)
	}
	return out
}

// TestNPMClientThroughMirror installs tarballs with the real npm through a mirror started in the test, with a fake
// registry as its upstream. The pull token reaches npm as the environment variable of the .npmrc that the client
// setup shows, and npm sends it as a bearer token.
func TestNPMClientThroughMirror(t *testing.T) {
	bin, err := exec.LookPath("npm")
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("npm is not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	// The mirror needs the URL of the front for its tarball URLs, so the handler comes after the start.
	inner := &lateHandler{}
	front := httptest.NewServer(inner)
	t.Cleanup(front.Close)
	w := tarballWorld{}
	e := newE2E(t, "npm", w, func(s *config.Settings) { s.Repository.PublicURL = front.URL })
	inner.set(clientAddress(e.port.Config.Handler))
	registry := front.URL + "/npm/main/"
	c := newNPMClient(t, bin, registry, e.token)
	t.Run("old served, young hidden and blocked", func(t *testing.T) { npmClientCooldown(t, e, c, w, registry) })
	t.Run("changed hash blocked", func(t *testing.T) { npmClientChangedHash(t, e, c, w, registry) })
}

func npmClientCooldown(t *testing.T, e *e2e, c *npmClient, w tarballWorld, registry string) {
	c.t = t
	pkg := "demo"
	c1 := w.content(pkg, "1.0.0", "a")
	w.publish(e.up, pkg, []release{{"1.0.0", old, c1, false}, {"1.1.0", young, w.content(pkg, "1.1.0", "b"), false}})
	// latest of the upstream names the young version; the mirror moves it to the old one.
	c.installed(pkg, pkg, "1.0.0", c1, "a")
	if out := c.refused(pkg + "@1.1.0"); !strings.Contains(out, "ETARGET") {
		t.Errorf("the young version is not missing from the document:\n%s", out)
	}
	// The young tarball by its URL on the mirror, as a lock file names it.
	if out := c.refused(registry + w.file(pkg, "1.1.0")); !strings.Contains(out, "403") {
		t.Errorf("the young tarball is not refused with 403:\n%s", out)
	}
	if n := e.up.count(w.source(pkg, "1.1.0")); n != 0 {
		t.Errorf("the young tarball was fetched %d times", n)
	}
	if !e.auditHas(audit.PackageServe, "ok", pkg) || !e.auditHas(audit.PackageBlock, "cooldown-active", pkg) {
		t.Error("the audit log misses the serve or the block")
	}
}

// npmClientChangedHash installs a tarball, then the registry states other bytes with their integrity for the same
// version, and the mirror, which lost its copy, fetches again. The new bytes differ from the hash record: the version
// leaves the document, latest moves to the older version, and the tarball by its URL is blocked.
func npmClientChangedHash(t *testing.T, e *e2e, c *npmClient, w tarballWorld, registry string) {
	c.t = t
	pkg := "swap"
	c0, c1 := w.content(pkg, "0.9.0", "a"), w.content(pkg, "1.0.0", "a")
	older := release{"0.9.0", old, c0, false}
	w.publish(e.up, pkg, []release{older, {"1.0.0", old, c1, false}})
	c.installed(pkg, pkg, "1.0.0", c1, "a")
	e.removeBlobs()
	w.publish(e.up, pkg, []release{older, {"1.0.0", old, w.content(pkg, "1.0.0", "evil"), false}})
	c.installed(pkg, pkg, "0.9.0", c0, "a")
	if out := c.refused(pkg + "@1.0.0"); !strings.Contains(out, "ETARGET") {
		t.Errorf("the changed version is not missing from the document:\n%s", out)
	}
	if out := c.refused(registry + w.file(pkg, "1.0.0")); !strings.Contains(out, "403") {
		t.Errorf("the changed tarball is not refused with 403:\n%s", out)
	}
	if !e.auditHas(audit.PackageBlock, "hash-mismatch", pkg) {
		t.Error("the audit log has no block hash-mismatch")
	}
}
