// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
)

// cargoClientTimeout bounds one run of cargo. Every request goes to a server in this process; the limit only ends a
// run that hangs.
const cargoClientTimeout = 2 * time.Minute

// crateWorld is cargoWorld with .crate files that cargo unpacks: a gzip tar archive whose entries sit below
// "<name>-<version>/" and hold a Cargo.toml (https://doc.rust-lang.org/cargo/reference/registry-web-api.html,
// "Publish").
type crateWorld struct{ cargoWorld }

// content returns a crate whose src/lib.rs holds seed, so two seeds give two checksums.
func (crateWorld) content(pkg, version, seed string) []byte {
	dir := pkg + "-" + version + "/"
	manifest := fmt.Sprintf("[package]\nname = %q\nversion = %q\nedition = \"2021\"\n", pkg, version)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	var err error
	for _, f := range []struct{ name, body string }{
		{dir + "Cargo.toml", manifest},
		{dir + "src/lib.rs", fmt.Sprintf("pub const SEED: &str = %q;\n", seed)},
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

// cargoClient runs the real cargo against a mirror. Its config is a config.toml in its own CARGO_HOME under
// t.TempDir(), in the form the client setup shows (docs/screens/client-setup.md), and the token comes from
// CARGO_REGISTRIES_MIRROR_TOKEN.
type cargoClient struct {
	t    *testing.T
	bin  string
	env  []string
	root string
	// home is CARGO_HOME.
	home string
	runs int
}

// cargoKept are the variables of the parent that start with RUST or CARGO and still reach cargo: the rustup proxy
// that PATH may name finds its toolchain through them. It only reads there.
var cargoKept = []string{"RUSTUP_HOME", "RUSTUP_TOOLCHAIN"}

// cargoDropped are the variables of the parent that never reach cargo, beside every name that starts with CARGO_ or
// RUST: settings of the user, compiler wrappers, and proxies.
var cargoDropped = []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
	"XDG_DATA_HOME", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR"}

// newCargoClient returns a client whose only registry is the sparse index at index, which replaces crates.io, with
// token as its token.
func newCargoClient(t *testing.T, bin, index, token string) *cargoClient {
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
	c := &cargoClient{t: t, bin: bin, root: root, home: dir("cargo")}
	// cargo sends a token to a registry with auth-required only through a credential provider configured for it
	// (https://doc.rust-lang.org/cargo/reference/registry-authentication.html); cargo:token reads the variable.
	cfg := "[registries.mirror]\nindex = \"sparse+" + index + "\"\ncredential-provider = \"cargo:token\"\n\n" +
		"[source.crates-io]\nreplace-with = \"mirror\"\n"
	if err := os.WriteFile(filepath.Join(c.home, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	set := map[string]string{
		"HOME": home, "USERPROFILE": home, "APPDATA": dir("appdata"), "LOCALAPPDATA": dir("localappdata"),
		"XDG_CONFIG_HOME": dir("config"), "XDG_CACHE_HOME": dir("cache"), "XDG_DATA_HOME": dir("data"),
		"CARGO_HOME": c.home, "CARGO_TARGET_DIR": dir("target"), "CARGO_REGISTRIES_MIRROR_TOKEN": token,
		"CARGO_NET_RETRY": "0", "CARGO_TERM_COLOR": "never", "CARGO_TERM_PROGRESS_WHEN": "never",
		// A rustup proxy without a toolchain would install one from the network.
		"RUSTUP_AUTO_INSTALL": "0",
	}
	if os.Getenv("RUSTUP_HOME") == "" {
		// The rustup proxy looks for its toolchains below the home folder, which the test moved.
		if h, err := os.UserHomeDir(); err == nil {
			set["RUSTUP_HOME"] = filepath.Join(h, ".rustup")
		}
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !cargoPasses(strings.ToUpper(k)) {
			continue
		}
		c.env = append(c.env, kv)
	}
	for k, v := range set {
		c.env = append(c.env, k+"="+v)
	}
	return c
}

func cargoPasses(name string) bool {
	for _, k := range cargoKept {
		if name == k {
			return true
		}
	}
	if strings.HasPrefix(name, "CARGO") || strings.HasPrefix(name, "RUST") {
		return false
	}
	for _, d := range cargoDropped {
		if name == d {
			return false
		}
	}
	return true
}

// fetch runs cargo fetch in a new package that depends on dep, a line of [dependencies], and returns the package,
// the output, and whether the run exited with 0. A run that cannot start or hangs ends the test.
func (c *cargoClient) fetch(dep string) (string, string, bool) {
	c.t.Helper()
	c.runs++
	app := filepath.Join(c.root, fmt.Sprintf("app-%d", c.runs))
	manifest := "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n" + dep + "\n"
	err := errors.Join(os.MkdirAll(filepath.Join(app, "src"), 0o700),
		os.WriteFile(filepath.Join(app, "Cargo.toml"), []byte(manifest), 0o600),
		os.WriteFile(filepath.Join(app, "src", "lib.rs"), nil, 0o600))
	if err != nil {
		c.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(c.t.Context(), cargoClientTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.bin, "fetch")
	cmd.Dir, cmd.Env = app, c.env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return app, string(out), true
	case ctx.Err() != nil:
		c.t.Fatalf("cargo fetch of %s did not end in %v:\n%s", dep, cargoClientTimeout, out)
	case !errors.As(err, &exit):
		c.t.Fatalf("cargo fetch of %s: %v", dep, err)
	}
	return app, string(out), false
}

// fetched runs cargo fetch for dep and checks that the lock file names pkg at version with the checksum of crate,
// and that the download cache of cargo holds crate byte for byte.
func (c *cargoClient) fetched(dep, pkg, version string, crate []byte) {
	c.t.Helper()
	app, out, ok := c.fetch(dep)
	if !ok {
		c.t.Fatalf("cargo fetch of %s failed:\n%s", dep, out)
	}
	lock, err := os.ReadFile(filepath.Join(app, "Cargo.lock"))
	entry := fmt.Sprintf("name = %q\nversion = %q\n", pkg, version)
	if err != nil || !strings.Contains(string(lock), entry) ||
		!strings.Contains(string(lock), "checksum = \""+sha256Hex(crate)+"\"") {
		c.t.Errorf("the lock file misses %s %s with its checksum: %v\n%s", pkg, version, err, lock)
	}
	// The cache has one folder per registry, named after its index URL (cargo/sources/registry/mod.rs).
	files, err := filepath.Glob(filepath.Join(c.home, "registry", "cache", "*", pkg+"-"+version+".crate"))
	if err != nil || len(files) != 1 {
		c.t.Fatalf("the download cache has %d files of %s %s: %v", len(files), pkg, version, err)
	}
	if got, err := os.ReadFile(files[0]); err != nil || !bytes.Equal(got, crate) {
		c.t.Errorf("the cached crate differs from the upstream crate: %v", err)
	}
}

// refused runs cargo fetch for dep, expects it to fail because the index has no version that matches, and returns
// the output.
func (c *cargoClient) refused(dep string) {
	c.t.Helper()
	_, out, ok := c.fetch(dep)
	if ok {
		c.t.Fatalf("cargo fetch of %s succeeded, want a refusal:\n%s", dep, out)
	}
	if !strings.Contains(out, "failed to select a version") {
		c.t.Errorf("cargo fetch of %s did not miss the version in the index:\n%s", dep, out)
	}
}

// TestCargoClientThroughMirror fetches crates with the real cargo through a mirror started in the test, with a fake
// sparse index as its upstream. The mirror replaces crates.io, as the client setup shows, and cargo sends the pull
// token from CARGO_REGISTRIES_MIRROR_TOKEN as the whole Authorization header, because the config.json of the mirror
// has auth-required.
func TestCargoClientThroughMirror(t *testing.T) {
	bin, err := exec.LookPath("cargo")
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("cargo is not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	var inner http.Handler
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	w := crateWorld{cargoWorld{t}}
	e := newE2E(t, "cargo", w, func(s *config.Settings) { s.Repository.PublicURL = front.URL })
	inner = clientAddress(e.port.Config.Handler)
	index := front.URL + "/cargo/main/"
	t.Run("old served, young hidden and blocked", func(t *testing.T) {
		cargoClientCooldown(t, e, newCargoClient(t, bin, index, e.token), w)
	})
	t.Run("changed hash blocked", func(t *testing.T) {
		cargoClientChangedHash(t, e, newCargoClient(t, bin, index, e.token), w)
	})
	t.Run("no token refused", func(t *testing.T) {
		c := newCargoClient(t, bin, index, "")
		if _, out, ok := c.fetch(`demo = "1"`); ok || !strings.Contains(out, "401") {
			t.Errorf("cargo fetch without a token was not refused with 401:\n%s", out)
		}
	})
}

// TestCargoBareToken sends the pull token as the whole Authorization header, as cargo does, also where cargo is not
// installed. It keeps the token format that the repository port reads equal to the one the auth package makes.
func TestCargoBareToken(t *testing.T) {
	w := cargoWorld{t}
	e := newE2E(t, "cargo", w, nil)
	for _, tc := range []struct {
		value  string
		status int
	}{
		{e.token, http.StatusOK},
		{strings.ToUpper(e.token), http.StatusUnauthorized},
		{e.token + "0", http.StatusUnauthorized},
	} {
		req, err := http.NewRequest(http.MethodGet, e.port.URL+"/cargo/main/config.json", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", tc.value)
		resp, err := e.port.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Errorf("config.json with a bare header = %d, want %d", resp.StatusCode, tc.status)
		}
	}
}

func cargoClientCooldown(t *testing.T, e *e2e, c *cargoClient, w crateWorld) {
	pkg := "demo"
	c1 := w.content(pkg, "1.0.0", "a")
	w.publish(e.up, pkg, []release{{"1.0.0", old, c1, false}, {"1.1.0", young, w.content(pkg, "1.1.0", "b"), false}})
	c.fetched(`demo = "1"`, pkg, "1.0.0", c1)
	c.refused(`demo = "=1.1.0"`)
	// cargo asks for a file only after the index listed its version; a lock file that names the young version
	// fails the same way. The download path of the young version, as the dl template of the mirror gives it:
	e.want(w.file(pkg, "1.1.0"), http.StatusForbidden, "cooldown-active")
	if n := e.up.count(w.source(pkg, "1.1.0")); n != 0 {
		t.Errorf("the young crate was fetched %d times", n)
	}
	if !e.auditHas(audit.PackageServe, "ok", pkg) || !e.auditHas(audit.PackageBlock, "cooldown-active", pkg) {
		t.Error("the audit log misses the serve or the block")
	}
}

// cargoClientChangedHash fetches a crate, then the index states other bytes with their checksum for the same
// version, and the mirror, which lost its copy, fetches again. The new bytes differ from the hash record: the
// version leaves the index, cargo resolves to the older version, and the download is blocked.
func cargoClientChangedHash(t *testing.T, e *e2e, c *cargoClient, w crateWorld) {
	pkg := "swap"
	c0, c1 := w.content(pkg, "0.9.0", "a"), w.content(pkg, "1.0.0", "a")
	older := release{"0.9.0", old, c0, false}
	w.publish(e.up, pkg, []release{older, {"1.0.0", old, c1, false}})
	c.fetched(`swap = "0.9"`, pkg, "0.9.0", c0)
	c.fetched(`swap = "1"`, pkg, "1.0.0", c1)
	e.removeBlobs()
	w.publish(e.up, pkg, []release{older, {"1.0.0", old, w.content(pkg, "1.0.0", "evil"), false}})
	c.fetched(`swap = ">=0.9"`, pkg, "0.9.0", c0)
	c.refused(`swap = "=1.0.0"`)
	e.want(w.file(pkg, "1.0.0"), http.StatusForbidden, "hash-mismatch")
	if !e.auditHas(audit.PackageBlock, "hash-mismatch", pkg) {
		t.Error("the audit log has no block hash-mismatch")
	}
}
