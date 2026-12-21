// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ociClientTimeout bounds one run of podman or skopeo. Every request goes to a server in this process; the limit
// only ends a run that hangs.
const ociClientTimeout = 2 * time.Minute

// ociDropped are the variables of the parent that never reach the client, beside every name that starts with
// CONTAINERS_: settings of the user, credentials, and proxies. XDG_RUNTIME_DIR stays, because rootless podman
// finds the user namespace it already made through it; --tmpdir keeps its other state under the test folder.
var ociDropped = []string{"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "TMPDIR",
	"REGISTRY_AUTH_FILE", "DOCKER_CONFIG", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE",
	"SSL_CERT_DIR"}

// ociClient runs podman or skopeo against a mirror. Its home, configuration, signature policy, image storage, and
// credentials are files under t.TempDir(); nothing of the user is read or written.
type ociClient struct {
	t    *testing.T
	bin  string
	root string
	env  []string
	// certs holds the certificate of the repository port as ca.crt; auth is the credentials file.
	certs, auth string
	runs        int
}

// newOCIClient returns a client of m. With a token, the credentials file holds it as the password of Basic
// authentication, as the client setup shows for a pull token (docs/screens/client-setup.md).
func newOCIClient(t *testing.T, bin string, m *ociMirror, token string) *ociClient {
	t.Helper()
	c := &ociClient{t: t, bin: bin, root: t.TempDir()}
	t.Cleanup(c.writable)
	home := c.dir("home")
	c.certs, c.auth = c.dir("certs"), filepath.Join(c.root, "auth.json")
	auths := map[string]any{}
	if token != "" {
		auths[m.addr] = map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte("ci:" + token))}
	}
	authJSON, _ := json.Marshal(map[string]any{"auths": auths})
	// The test images carry no signatures, so the policy accepts any image; the user's policy is not read.
	policy := `{"default":[{"type":"insecureAcceptAnything"}]}`
	storage := fmt.Sprintf("[storage]\ndriver = \"vfs\"\nrunroot = %q\ngraphroot = %q\n", c.dir("run"),
		c.dir("storage"))
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.port.Certificate().Raw})
	config := filepath.Join(home, ".config")
	empty := filepath.Join(c.root, "empty.conf")
	err := errors.Join(os.MkdirAll(filepath.Join(config, "containers"), 0o700),
		os.WriteFile(c.auth, authJSON, 0o600),
		os.WriteFile(filepath.Join(config, "containers", "policy.json"), []byte(policy), 0o600),
		os.WriteFile(filepath.Join(c.root, "storage.conf"), []byte(storage), 0o600),
		os.WriteFile(filepath.Join(c.certs, "ca.crt"), cert, 0o600),
		os.WriteFile(empty, nil, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(k, "CONTAINERS_") && !containsName(ociDropped, k) {
			c.env = append(c.env, kv)
		}
	}
	c.env = append(c.env, "HOME="+home, "XDG_CONFIG_HOME="+config, "XDG_DATA_HOME="+c.dir("data"),
		"XDG_CACHE_HOME="+c.dir("cache"), "TMPDIR="+c.dir("tmp"), "CONTAINERS_CONF="+empty,
		"CONTAINERS_REGISTRIES_CONF="+empty, "CONTAINERS_STORAGE_CONF="+filepath.Join(c.root, "storage.conf"))
	return c
}

func containsName(names []string, name string) bool {
	for _, n := range names {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// writable makes every folder under the root writable again, so the cleanup of t.TempDir() can remove it: podman
// stores the root of a layer with mode 0555.
func (c *ociClient) writable() {
	err := filepath.WalkDir(c.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		return os.Chmod(p, 0o700)
	})
	if err != nil {
		c.t.Error(err)
	}
}

func (c *ociClient) dir(name string) string {
	p := filepath.Join(c.root, name)
	if err := os.MkdirAll(p, 0o700); err != nil {
		c.t.Fatal(err)
	}
	return p
}

// run runs the client with args and returns its output and whether it exited with 0. A run that cannot start or
// hangs ends the test.
func (c *ociClient) run(args ...string) (string, bool) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(c.t.Context(), ociClientTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.bin, args...)
	cmd.Env, cmd.Dir = c.env, c.root
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(out), true
	case ctx.Err() != nil:
		c.t.Fatalf("%s %s did not end in %v:\n%s", filepath.Base(c.bin), args[0], ociClientTimeout, out)
	case !errors.As(err, &exit):
		c.t.Fatalf("%s %s: %v", filepath.Base(c.bin), args[0], err)
	}
	return string(out), false
}

// podmanPull pulls ref with podman into the storage of the client and returns the digest of the manifest podman
// stored, or the output of a failed pull.
func (c *ociClient) podmanPull(ref string) (string, bool) {
	c.t.Helper()
	// Image storage and state of the client only; events would go to the journal of the user.
	global := []string{"--root", filepath.Join(c.root, "storage"), "--runroot", filepath.Join(c.root, "run"),
		"--tmpdir", c.dir("libpod"), "--storage-driver", "vfs", "--events-backend", "none"}
	out, ok := c.run(append(global, "pull", "--quiet", "--cert-dir", c.certs, "--authfile", c.auth, ref)...)
	if !ok {
		return out, false
	}
	out, ok = c.run(append(global, "image", "inspect", "--format", "{{.Digest}}", ref)...)
	if !ok {
		c.t.Fatalf("podman image inspect %s:\n%s", ref, out)
	}
	return strings.TrimSpace(out), true
}

// skopeoPull copies ref with skopeo into a new image layout and returns the digest of the manifest it holds, or
// the output of a failed copy. The layout must hold every blob of want byte for byte.
func (c *ociClient) skopeoPull(ref string, want image) (string, bool) {
	c.t.Helper()
	c.runs++
	layout := filepath.Join(c.root, fmt.Sprintf("layout-%d", c.runs))
	out, ok := c.run("copy", "--quiet", "--src-cert-dir", c.certs, "--src-authfile", c.auth,
		"docker://"+ref, "oci:"+layout+":pulled")
	if !ok {
		return out, false
	}
	var index struct {
		Manifests []struct{ Digest string } `json:"manifests"`
	}
	b, err := os.ReadFile(filepath.Join(layout, "index.json"))
	if err == nil {
		err = json.Unmarshal(b, &index)
	}
	if err != nil || len(index.Manifests) != 1 {
		c.t.Fatalf("the image layout has no single manifest: %v %s", err, b)
	}
	got := index.Manifests[0].Digest
	if got != want.digest() {
		return got, true
	}
	for d, blob := range want.blobs {
		stored, err := os.ReadFile(filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(d, "sha256:")))
		if err != nil || !bytes.Equal(stored, blob) {
			c.t.Errorf("the blob %s differs from the upstream blob: %v", d, err)
		}
	}
	return got, true
}

// lookPath returns the path of name, or skips the test when it is not installed.
func lookPath(t *testing.T, name string) string {
	t.Helper()
	bin, err := exec.LookPath(name)
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip(name + " is not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	return bin
}

// TestOCIClientsThroughMirror pulls images with the real skopeo and podman through a mirror started in the test.
// Its upstream is a registry with a token server on another host, which the upstream client asks for a pull token,
// as Docker Hub needs it. The client sends the mirror pull token by Basic authentication.
func TestOCIClientsThroughMirror(t *testing.T) {
	t.Run("skopeo", func(t *testing.T) {
		bin := lookPath(t, "skopeo")
		ociClientMoves(t, func(c *ociClient, ref string, want image) (string, bool) {
			return c.skopeoPull(ref, want)
		}, bin)
		ociClientTags(t, bin)
	})
	t.Run("podman", func(t *testing.T) {
		// podman on macOS and Windows runs in a virtual machine, which does not reach the loopback of the test.
		if runtime.GOOS != "linux" {
			t.Skip("podman pulls on the host only on Linux")
		}
		bin := lookPath(t, "podman")
		ociClientMoves(t, func(c *ociClient, ref string, _ image) (string, bool) { return c.podmanPull(ref) }, bin)
	})
}

// ociPull pulls ref with a client and returns the digest of the manifest, or the output of a failed pull.
type ociPull func(c *ociClient, ref string, want image) (string, bool)

// ociClientMoves pulls a tag, moves it upstream, and pulls again: the client gets the first image until the
// cooldown of the move ended, and the new image at once by its digest. A client without the token is refused.
func ociClientMoves(t *testing.T, pull ociPull, bin string) {
	reg := newRegistry(t)
	m := newOCIMirror(t, reg)
	c := newOCIClient(t, bin, m, m.token)
	a, b := newImage(t, "a"), newImage(t, "b")
	ref := m.addr + "/main/" + ociRepo
	want := func(r string, im image) {
		t.Helper()
		if got, ok := pull(c, r, im); !ok || got != im.digest() {
			t.Fatalf("%s: got %s, want %s", r, got, im.digest())
		}
	}
	reg.push("3", a)
	want(ref+":3", a)
	reg.push("3", b)
	want(ref+":3", a)
	want(ref+"@"+b.digest(), b)
	m.later.Store(int64(3 * 24 * time.Hour))
	want(ref+":3", b)
	if asked, auth := reg.tokenState(); asked == 0 || auth != "" {
		t.Errorf("the token server was asked %d times, with Authorization %q", asked, auth)
	}
	none := newOCIClient(t, bin, m, "")
	if out, ok := pull(none, ref+":3", b); ok || !strings.Contains(strings.ToLower(out), "unauthorized") {
		t.Errorf("a pull without a token was not refused as unauthorized:\n%s", out)
	}
}

// ociClientTags lists the tags with skopeo, which follows the Link of each page through the mirror.
func ociClientTags(t *testing.T, bin string) {
	reg := newRegistry(t)
	m := newOCIMirror(t, reg)
	c := newOCIClient(t, bin, m, m.token)
	im := newImage(t, "a")
	tags := []string{"1", "2", "3", "4", "5"}
	for _, tag := range tags {
		reg.push(tag, im)
	}
	out, ok := c.run("list-tags", "--cert-dir", c.certs, "--authfile", c.auth, "docker://"+m.addr+"/main/"+ociRepo)
	var list struct{ Tags []string }
	if !ok || json.Unmarshal([]byte(out), &list) != nil || strings.Join(list.Tags, ",") != strings.Join(tags, ",") {
		t.Fatalf("skopeo list-tags: %v\n%s", ok, out)
	}
	reg.mu.Lock()
	pages := reg.lists
	reg.mu.Unlock()
	if pages != 3 {
		t.Errorf("the registry served %d pages of the tag list, want 3", pages)
	}
}
