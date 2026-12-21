// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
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

// mvnClientTimeout bounds one run of mvn. Every request goes to a server in this process; the limit only ends a run
// that hangs, and allows for the start of the JVM.
const mvnClientTimeout = 3 * time.Minute

// pomWorld is mavenWorld whose file of a version is its POM, which Maven resolves as a parent without any plugin.
// Each file has a .sha1, which Maven checks by default, and a .sha256, as Maven Central sends them.
type pomWorld struct{ mavenWorld }

// content returns a POM of packaging pom whose description holds seed, so two seeds give two hashes.
func (pomWorld) content(pkg, version, seed string) []byte {
	group, artifact, _ := strings.Cut(pkg, ":")
	return fmt.Appendf(nil, "<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><modelVersion>4.0.0</modelVersion>"+
		"<groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version><packaging>pom</packaging>"+
		"<description>%s</description></project>\n", group, artifact, version, seed)
}

func (w pomWorld) file(pkg, version string) string {
	return strings.TrimSuffix(w.mavenWorld.file(pkg, version), ".jar") + ".pom"
}

func (w pomWorld) source(pkg, version string) string { return "/" + w.file(pkg, version) }

// publish writes maven-metadata.xml and, for each release, the POM, a jar, and their checksum files, all with the
// publish time as Last-Modified, which the mirror reads as the publish time.
func (w pomWorld) publish(u *fakeUpstream, pkg string, rs []release) {
	group, artifact, _ := strings.Cut(pkg, ":")
	put := func(path string, body []byte, at time.Time) {
		sum := sha1.Sum(body)
		u.set(path, body, at)
		u.set(path+".sha1", []byte(hex.EncodeToString(sum[:])), at)
		u.set(path+".sha256", []byte(sha256Hex(body)), at)
	}
	var list strings.Builder
	for _, r := range rs {
		list.WriteString("<version>" + r.version + "</version>")
		put(w.source(pkg, r.version), r.content, r.published)
		put("/"+w.mavenWorld.file(pkg, r.version), emptyJar(), r.published)
	}
	u.set("/"+w.meta(pkg), []byte("<metadata><groupId>"+group+"</groupId><artifactId>"+artifact+
		"</artifactId><versioning><versions>"+list.String()+"</versions></versioning></metadata>"), time.Time{})
}

// emptyJar returns a jar with a manifest only.
func emptyJar() []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, err := zw.Create("META-INF/MANIFEST.MF")
	if err == nil {
		_, err = f.Write([]byte("Manifest-Version: 1.0\r\n\r\n"))
	}
	if err = errors.Join(err, zw.Close()); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// mvnClient runs the real mvn against a mirror. Its settings.xml, in the form the client setup shows
// (docs/screens/client-setup.md), and its local repository are under t.TempDir(), and both the user and the global
// settings point to that file.
type mvnClient struct {
	t        *testing.T
	bin      string
	env      []string
	root     string
	settings string
	// repo is the local repository.
	repo string
	runs int
}

// mvnDropped are the variables of the parent that never reach mvn, beside every name that starts with MAVEN or M2:
// settings of the user, options that every JVM reads, and proxies.
var mvnDropped = []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
	"XDG_DATA_HOME", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
	"JDK_JAVA_OPTIONS", "MIRROR_TOKEN"}

// newMvnClient returns a client whose only repository is the mirror at url, for every repository a build names,
// with token as the password.
func newMvnClient(t *testing.T, bin, url, token string) *mvnClient {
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
	c := &mvnClient{t: t, bin: bin, root: root, settings: filepath.Join(root, "settings.xml"), repo: dir("repo")}
	settings := "<settings><interactiveMode>false</interactiveMode><mirrors><mirror><id>mirror</id>" +
		"<mirrorOf>*</mirrorOf><url>" + url + "</url></mirror></mirrors><servers><server><id>mirror</id>" +
		"<username>token</username><password>${env.MIRROR_TOKEN}</password></server></servers></settings>\n"
	if err := os.WriteFile(c.settings, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	set := map[string]string{
		"HOME": home, "USERPROFILE": home, "APPDATA": dir("appdata"), "LOCALAPPDATA": dir("localappdata"),
		"XDG_CONFIG_HOME": dir("config"), "XDG_CACHE_HOME": dir("cache"), "XDG_DATA_HOME": dir("data"),
		// The JVM takes user.home from the account, not from HOME, and Maven reads ~/.m2 there. The mvn script
		// reads mavenrc files unless MAVEN_SKIP_RC is set.
		"MAVEN_OPTS": "-Duser.home=" + home + " -Djava.io.tmpdir=" + dir("tmp"), "MAVEN_SKIP_RC": "1",
		"MIRROR_TOKEN": token,
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(k)
		if strings.HasPrefix(up, "MAVEN") || strings.HasPrefix(up, "M2") || mvnDrops(up) {
			continue
		}
		c.env = append(c.env, kv)
	}
	for k, v := range set {
		c.env = append(c.env, k+"="+v)
	}
	return c
}

func mvnDrops(name string) bool {
	for _, d := range mvnDropped {
		if name == d {
			return true
		}
	}
	return false
}

// build runs mvn validate in a new project with the parent pkg at version, which may be a range, and returns the
// output and whether the run exited with 0. The project has packaging pom, so validate runs no plugin, and Maven
// resolves the parent while it reads the project. With extension, the project also names the jar of the parent at
// that version as a build extension, which Maven resolves and loads while it reads the project. A run that cannot
// start or hangs ends the test.
func (c *mvnClient) build(pkg, version, extension string) (string, bool) {
	c.t.Helper()
	c.runs++
	app := filepath.Join(c.root, fmt.Sprintf("app-%d", c.runs))
	group, artifact, _ := strings.Cut(pkg, ":")
	pom := fmt.Sprintf("<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><modelVersion>4.0.0</modelVersion>"+
		"<parent><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version><relativePath/></parent>"+
		"<artifactId>app</artifactId><version>1.0.0</version><packaging>pom</packaging>%s</project>\n",
		group, artifact, version, mvnExtension(group, artifact, extension))
	err := errors.Join(os.MkdirAll(app, 0o700), os.WriteFile(filepath.Join(app, "pom.xml"), []byte(pom), 0o600))
	if err != nil {
		c.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(c.t.Context(), mvnClientTimeout)
	defer cancel()
	// --strict-checksums fails the build on a checksum that does not match, where the default only warns.
	cmd := exec.CommandContext(ctx, c.bin, "--batch-mode", "--no-transfer-progress", "--strict-checksums",
		"--update-snapshots", "--settings", c.settings, "--global-settings", c.settings,
		"-Dmaven.repo.local="+c.repo, "validate")
	cmd.Dir, cmd.Env = app, c.env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(out), true
	case ctx.Err() != nil:
		c.t.Fatalf("mvn validate with %s %s did not end in %v:\n%s", pkg, version, mvnClientTimeout, out)
	case !errors.As(err, &exit):
		c.t.Fatalf("mvn validate with %s %s: %v", pkg, version, err)
	}
	return string(out), false
}

func mvnExtension(group, artifact, version string) string {
	if version == "" {
		return ""
	}
	return "<build><extensions><extension><groupId>" + group + "</groupId><artifactId>" + artifact +
		"</artifactId><version>" + version + "</version></extension></extensions></build>"
}

// resolved runs a build with the parent pkg at version and the jar of pkg at want as a build extension, and checks
// that the local repository holds the POM and the jar of want byte for byte.
func (c *mvnClient) resolved(w pomWorld, pkg, version, want string, pom []byte) {
	c.t.Helper()
	out, ok := c.build(pkg, version, want)
	if !ok {
		c.t.Fatalf("mvn validate with %s %s failed:\n%s", pkg, version, out)
	}
	for path, body := range map[string][]byte{w.file(pkg, want): pom, w.mavenWorld.file(pkg, want): emptyJar()} {
		got, err := os.ReadFile(filepath.Join(c.repo, filepath.FromSlash(path)))
		if err != nil || !bytes.Equal(got, body) {
			c.t.Errorf("the local repository misses the upstream file %s: %v\n%s", path, err, out)
		}
	}
}

// refused runs a build with the parent pkg at version, expects it to fail, and checks that mvn shows the reason code
// of the mirror, which it reads from the problem details of the answer.
func (c *mvnClient) refused(pkg, version, code string) {
	c.t.Helper()
	out, ok := c.build(pkg, version, "")
	if ok {
		c.t.Fatalf("mvn validate with %s %s succeeded, want the block %s:\n%s", pkg, version, code, out)
	}
	if !strings.Contains(out, "status=403") || !strings.Contains(out, code) {
		c.t.Errorf("mvn validate with %s %s does not show 403 and the reason %s:\n%s", pkg, version, code, out)
	}
}

// TestMavenClientThroughMirror resolves artifacts with the real mvn through a mirror started in the test, with a
// fake Maven repository as its upstream. The mirror stands in for every repository, and mvn sends the pull token from
// MIRROR_TOKEN as the password of HTTP Basic authentication.
func TestMavenClientThroughMirror(t *testing.T) {
	bin, err := exec.LookPath("mvn")
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("mvn is not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	var inner http.Handler
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	w := pomWorld{mavenWorld{t}}
	e := newE2E(t, "maven", w, func(s *config.Settings) { s.Repository.PublicURL = front.URL })
	inner = clientAddress(e.port.Config.Handler)
	url := front.URL + "/maven/main/"
	t.Run("old served, young hidden and blocked", func(t *testing.T) {
		mvnClientCooldown(t, e, newMvnClient(t, bin, url, e.token), w)
	})
	t.Run("changed hash blocked", func(t *testing.T) {
		mvnClientChangedHash(t, e, func() *mvnClient { return newMvnClient(t, bin, url, e.token) }, w)
	})
	t.Run("no token refused", func(t *testing.T) {
		c := newMvnClient(t, bin, url, "")
		if out, ok := c.build(w.pkg("demo"), "1.0.0", ""); ok || !strings.Contains(out, "401") {
			t.Errorf("mvn validate without a token was not refused with 401:\n%s", out)
		}
	})
}

func mvnClientCooldown(t *testing.T, e *e2e, c *mvnClient, w pomWorld) {
	pkg := w.pkg("demo")
	c1 := w.content(pkg, "1.0.0", "a")
	w.publish(e.up, pkg, []release{{"1.0.0", old, c1, false}, {"1.1.0", young, w.content(pkg, "1.1.0", "b"), false}})
	// The range takes the newest version in maven-metadata.xml; the mirror leaves the young one out. The extension
	// is the jar of the old version.
	c.resolved(w, pkg, "[1.0.0,2.0.0)", "1.0.0", c1)
	c.refused(pkg, "1.1.0", "cooldown-active")
	if n := e.up.count(w.source(pkg, "1.1.0")); n != 0 {
		t.Errorf("the young POM was fetched %d times", n)
	}
	if !e.auditHas(audit.PackageServe, "ok", pkg) || !e.auditHas(audit.PackageBlock, "cooldown-active", pkg) {
		t.Error("the audit log misses the serve or the block")
	}
}

// mvnClientChangedHash resolves a POM, then the upstream states other bytes with their checksums for the same
// version, and the mirror, which lost its copy, fetches again. maven-metadata.xml carries no hash, so the version
// stays in the list; the new bytes differ from the hash record and the POM is blocked. The second client has an empty
// local repository.
func mvnClientChangedHash(t *testing.T, e *e2e, client func() *mvnClient, w pomWorld) {
	pkg := w.pkg("swap")
	c1 := w.content(pkg, "1.0.0", "a")
	w.publish(e.up, pkg, []release{{"1.0.0", old, c1, false}})
	client().resolved(w, pkg, "1.0.0", "1.0.0", c1)
	e.removeBlobs()
	w.publish(e.up, pkg, []release{{"1.0.0", old, w.content(pkg, "1.0.0", "evil"), false}})
	client().refused(pkg, "1.0.0", "hash-mismatch")
	if !e.auditHas(audit.PackageBlock, "hash-mismatch", pkg) {
		t.Error("the audit log has no block hash-mismatch")
	}
}
