// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
)

// aptTimeout bounds one run of apt-get. Every request goes to a server in this process; the limit only ends a run
// that hangs.
const aptTimeout = 2 * time.Minute

// aptClient runs the real apt-get against a mirror. Its configuration, lists, cache, and state are in a private
// folder named through APT_CONFIG and Dir (apt.conf(5)), and the parent environment does not reach it, so it reads
// no source and no setting of the host.
type aptClient struct {
	t    *testing.T
	bin  string
	root string
	env  []string
}

// newAPTClient writes a configuration whose only source is the mirror at baseURL, with the pull token in an
// auth.conf.d file, as docs/screens/client-setup.md shows it. The signature of the test archive is not real, so the
// source has Trusted: yes, which accepts a source that fails the signature check (sources.list(5)); the hash chain
// of mirror does not depend on the signature.
func newAPTClient(t *testing.T, bin, baseURL, token string) *aptClient {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"etc/apt/sources.list.d", "etc/apt/apt.conf.d", "etc/apt/auth.conf.d",
		"etc/apt/preferences.d", "etc/apt/trusted.gpg.d", "var/lib/apt/lists/partial",
		"var/cache/apt/archives/partial", "var/lib/dpkg", "var/log/apt", "home", "dl"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(d)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	conf := "Dir \"" + root + "/\";\nDir::Etc::parts \"" + root + "/etc/apt/apt.conf.d\";\n" +
		"Dir::State::status \"" + root + "/var/lib/dpkg/status\";\nAPT::Architecture \"amd64\";\n" +
		"APT::Architectures { \"amd64\"; };\nDebug::NoLocking \"true\";\nAcquire::Languages \"none\";\n"
	sources := "Types: deb\nURIs: " + baseURL + "\nSuites: trixie\nComponents: main\nTrusted: yes\n"
	// An entry with the protocol written out also matches http (apt_auth.conf(5)); the test port has no TLS.
	auth := "machine " + u.Scheme + "://" + u.Host + u.Path + "\nlogin ci\npassword " + token + "\n"
	for name, body := range map[string]string{"etc/apt/apt.conf": conf, "var/lib/dpkg/status": "",
		"etc/apt/sources.list.d/mirror.sources": sources, "etc/apt/auth.conf.d/mirror.conf": auth} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + filepath.Join(root, "home"), "LANG=C", "LC_ALL=C",
		"APT_CONFIG=" + filepath.Join(root, "etc", "apt", "apt.conf")}
	return &aptClient{t: t, bin: bin, root: root, env: env}
}

// run runs apt-get with args in the download folder and returns the output and whether it exited with 0.
func (c *aptClient) run(args ...string) (string, bool) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(c.t.Context(), aptTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.bin, args...)
	cmd.Dir, cmd.Env = filepath.Join(c.root, "dl"), c.env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(out), true
	case ctx.Err() != nil:
		c.t.Fatalf("apt-get %s did not end in %v:\n%s", strings.Join(args, " "), aptTimeout, out)
	case !errors.As(err, &exit):
		c.t.Fatalf("apt-get %s: %v", strings.Join(args, " "), err)
	}
	return string(out), false
}

// TestAPTClientThroughMirror updates the lists and downloads a package with the real apt-get through a mirror
// started in the test, with a fake archive as its upstream. apt-get download needs no root.
func TestAPTClientThroughMirror(t *testing.T) {
	bin, err := exec.LookPath("apt-get")
	if err != nil {
		t.Skip("apt-get is not installed")
	}
	e := newE2E(t, "apt", aptWorld{t}, nil)
	c := newAPTClient(t, bin, e.port.URL+"/apt/main/", e.token)
	demo := aptPackage{name: "demo", version: "1.0-1", content: []byte("deb demo")}
	aptArchive(e.up, "", []aptPackage{demo}, aptOptions{release: true})
	if out, ok := c.run("update"); !ok {
		t.Fatalf("apt-get update failed:\n%s", out)
	}
	if out, ok := c.run("download", "demo"); !ok {
		t.Fatalf("apt-get download demo failed:\n%s", out)
	}
	got, err := os.ReadFile(filepath.Join(c.root, "dl", filepath.Base(demo.filename())))
	if err != nil || string(got) != string(demo.content) {
		t.Fatalf("the downloaded package = %q, %v", got, err)
	}
	if !e.auditHas(audit.PackageServe, "ok", "demo") || !e.auditHas(audit.PackageServe, "ok", "dists") {
		t.Error("the audit log misses the serve of the package or of the index")
	}
	// The upstream sends other bytes under the same name and version: mirror blocks them, and apt shows 403.
	evil := demo
	evil.content = []byte("evil")
	aptArchive(e.up, "", []aptPackage{evil}, aptOptions{release: true})
	if out, ok := c.run("update"); !ok {
		t.Fatalf("apt-get update failed:\n%s", out)
	}
	_ = os.Remove(filepath.Join(c.root, "dl", filepath.Base(demo.filename())))
	if out, ok := c.run("download", "demo"); ok || !strings.Contains(out, "403") {
		t.Fatalf("apt-get download of a package whose hash changed: ok %v:\n%s", ok, out)
	}
	if !e.auditHas(audit.PackageBlock, "hash-mismatch", "demo") {
		t.Error("the audit log has no block hash-mismatch")
	}
}
