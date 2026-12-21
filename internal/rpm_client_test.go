// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
)

// dnfTimeout bounds one run of dnf5. Every request goes to a server in this process; the limit only ends a run that
// hangs.
const dnfTimeout = 2 * time.Minute

// dnfClient runs the real dnf5 against a mirror. Its configuration, cache, state, and logs are in a private folder,
// and the parent environment does not reach it, so it reads no repository and no setting of the host.
type dnfClient struct {
	t    *testing.T
	bin  string
	root string
	env  []string
	args []string
}

// newDNFClient writes a configuration whose only repository is the mirror at baseURL, with the pull token as the
// password, as docs/screens/client-setup.md shows it.
func newDNFClient(t *testing.T, bin, baseURL, token string) *dnfClient {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"repos", "home", "cache", "vars", "tmp"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	conf := "[main]\ncachedir=" + filepath.Join(root, "cache") + "\nsystem_cachedir=" + filepath.Join(root, "cache") +
		"\nreposdir=" + filepath.Join(root, "repos") + "\nvarsdir=" + filepath.Join(root, "vars") +
		"\nlogdir=" + filepath.Join(root, "home") + "\nzchunk=False\ninstall_weak_deps=False\n"
	// pkg_gpgcheck is off because the test packages are not signed; the hash chain of mirror does not depend on it.
	repo := "[mirror]\nname=mirror\nbaseurl=" + baseURL + "\nusername=ci\npassword=" + token +
		"\npkg_gpgcheck=0\nrepo_gpgcheck=0\nmetadata_expire=0\nskip_if_unavailable=0\n"
	if err := os.WriteFile(filepath.Join(root, "dnf.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "repos", "mirror.repo"), []byte(repo), 0o600); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home")
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "LANG=C", "LC_ALL=C",
		"XDG_CONFIG_HOME=" + home, "XDG_CACHE_HOME=" + home, "XDG_STATE_HOME=" + home, "XDG_DATA_HOME=" + home,
		"TMPDIR=" + filepath.Join(root, "tmp")}
	return &dnfClient{t: t, bin: bin, root: root, env: env, args: []string{"--config=" + filepath.Join(root, "dnf.conf"),
		"--setopt=reposdir=" + filepath.Join(root, "repos"), "--releasever=44", "--no-plugins", "--assumeyes"}}
}

// run runs dnf5 with args, under prefix when it is not empty, and returns the output and whether it exited with 0.
func (c *dnfClient) run(prefix []string, args ...string) (string, bool) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(c.t.Context(), dnfTimeout)
	defer cancel()
	argv := append(append(append([]string{}, prefix...), c.bin), append(append([]string{}, c.args...), args...)...)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir, cmd.Env = c.root, c.env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(out), true
	case ctx.Err() != nil:
		c.t.Fatalf("dnf5 %s did not end in %v:\n%s", strings.Join(args, " "), dnfTimeout, out)
	case !errors.As(err, &exit):
		c.t.Fatalf("dnf5 %s: %v", strings.Join(args, " "), err)
	}
	return string(out), false
}

// download runs dnf5 download for pkg and returns the bytes of the file it wrote, or the output when it failed.
func (c *dnfClient) download(pkg string) ([]byte, string, bool) {
	c.t.Helper()
	dest, err := os.MkdirTemp(c.root, "dl")
	if err != nil {
		c.t.Fatal(err)
	}
	out, ok := c.run(nil, "download", "--destdir="+dest, pkg)
	if !ok {
		return nil, out, false
	}
	files, err := filepath.Glob(filepath.Join(dest, pkg+"-*.rpm"))
	if err != nil || len(files) != 1 {
		c.t.Fatalf("dnf5 download %s wrote %q: %v\n%s", pkg, files, err, out)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		c.t.Fatal(err)
	}
	return b, out, true
}

// TestDNFClientThroughMirror downloads and installs RPM packages with the real dnf5 through a mirror started in the
// test, with a fake repository as its upstream. The packages are built by buildRPM, so the test needs no rpmbuild.
func TestDNFClientThroughMirror(t *testing.T) {
	bin, err := exec.LookPath("dnf5")
	if err != nil {
		t.Skip("dnf5 is not installed")
	}
	w := rpmWorld{t}
	e := newE2E(t, "rpm", w, nil)
	c := newDNFClient(t, bin, e.port.URL+"/rpm/main/", e.token)
	demo := buildRPM("demo", "1.0.0", "1", "a")
	rpmRepo(e.up, "", []rpmPackage{{name: "demo", version: "1.0.0", release: "1", content: demo}}, rpmRepoOptions{})
	got, out, ok := c.download("demo")
	if !ok || string(got) != string(demo) {
		t.Fatalf("dnf5 download demo = %d bytes, %v:\n%s", len(got), ok, out)
	}
	if !e.auditHas(audit.PackageServe, "ok", "demo") || !e.auditHas(audit.PackageServe, "ok", "repodata") {
		t.Error("the audit log misses the serve of the package or of the package list")
	}
	t.Run("install", func(t *testing.T) { dnfInstall(t, c) })

	dnfBlocked(t, e, c)
	// Without the token, the mirror refuses the metadata.
	bad := newDNFClient(t, bin, e.port.URL+"/rpm/main/", "mirror_pull_0000000000000000_"+strings.Repeat("0", 64))
	if _, out, ok := bad.download("demo"); ok || !strings.Contains(out, "401") {
		t.Errorf("dnf5 with a wrong token: ok %v:\n%s", ok, out)
	}
	if got, body := e.get("repodata/repomd.xml"); got != http.StatusOK || !strings.Contains(body, "primary") {
		t.Errorf("repomd.xml = %d", got)
	}
}

// dnfBlocked checks that dnf5 gets no package whose bytes differ from the hash record or from the package list.
func dnfBlocked(t *testing.T, e *e2e, c *dnfClient) {
	// The upstream sends other bytes under the same name and version: mirror blocks them.
	rpmRepo(e.up, "", []rpmPackage{{name: "demo", version: "1.0.0", release: "1",
		content: buildRPM("demo", "1.0.0", "1", "evil")}}, rpmRepoOptions{})
	// dnf5 shows the status, not the body.
	if _, out, ok := c.download("demo"); ok || !strings.Contains(out, "Status code: 403") {
		t.Fatalf("dnf5 download of a package whose hash changed: ok %v:\n%s", ok, out)
	}
	if !e.auditHas(audit.PackageBlock, "hash-mismatch", "demo") {
		t.Error("the audit log has no block hash-mismatch")
	}
	// The package list names other bytes than the upstream sends.
	rpmRepo(e.up, "", []rpmPackage{{name: "other", version: "1", release: "1",
		content: buildRPM("other", "1", "1", "x"), listed: buildRPM("other", "1", "1", "y")}}, rpmRepoOptions{})
	if _, out, ok := c.download("other"); ok || !strings.Contains(out, "Status code: 502") {
		t.Fatalf("dnf5 download of a package that differs from the package list: ok %v:\n%s", ok, out)
	}
	if n := e.up.count("/Packages/other-1-1.noarch.rpm"); n == 0 {
		t.Error("the package was never fetched")
	}
}

// dnfInstall installs demo into a root of its own. dnf5 changes its root directory for that, which a user who is
// not root may do only in a user namespace; the test skips where unshare cannot make one. Root needs none.
func dnfInstall(t *testing.T, c *dnfClient) {
	var prefix []string
	if os.Geteuid() != 0 {
		unshare, err := exec.LookPath("unshare")
		if err != nil {
			t.Skip("unshare is not installed")
		}
		if out, err := exec.Command(unshare, "--map-root-user", "true").CombinedOutput(); err != nil {
			t.Skipf("unshare cannot make a user namespace: %v %s", err, out)
		}
		prefix = []string{unshare, "--map-root-user"}
	}
	root := filepath.Join(c.root, "installroot")
	if out, ok := c.run(prefix, "--installroot="+root, "install", "demo"); !ok {
		t.Fatalf("dnf5 install demo failed:\n%s", out)
	}
	b, err := os.ReadFile(filepath.Join(root, "usr", "share", "demo", "seed"))
	if err != nil || string(b) != "a\n" {
		t.Errorf("the installed file = %q, %v", b, err)
	}
}
