// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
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

// nugetClientTimeout bounds one run of dotnet. Every request goes to a server in this process; the limit only ends a
// run that hangs, and a first run of the SDK in an empty home folder takes several seconds.
const nugetClientTimeout = 3 * time.Minute

// nupkgWorld is nugetWorld with packages that dotnet restores: a zip archive with the .nuspec of the package at its
// root (https://learn.microsoft.com/en-us/nuget/reference/nuspec).
type nupkgWorld struct{ nugetWorld }

// content returns a package whose seed.txt holds seed, so two seeds give two hashes.
func (nupkgWorld) content(pkg, version, seed string) []byte {
	nuspec := `<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>` + pkg + `</id>
    <version>` + version + `</version>
    <authors>test</authors>
    <description>A package of the test.</description>
  </metadata>
</package>
`
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var err error
	for _, f := range []struct{ name, body string }{{pkg + ".nuspec", nuspec}, {"seed.txt", seed}} {
		fw, cerr := zw.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: old})
		err = errors.Join(err, cerr)
		if cerr == nil {
			_, werr := fw.Write([]byte(f.body))
			err = errors.Join(err, werr)
		}
	}
	if err = errors.Join(err, zw.Close()); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// nugetClient runs the real dotnet against a mirror. Its config is the nuget.config of the client setup
// (docs/screens/client-setup.md), passed with --configfile so that no config of the user or the system is read.
type nugetClient struct {
	t      *testing.T
	bin    string
	env    []string
	root   string
	config string
	// framework is the target framework of the SDK that runs, so the restore needs no targeting pack from a source.
	framework string
	runs      int
}

// nugetDropped are the variables of the parent that never reach dotnet, beside every name that starts with NUGET_,
// MSBUILD, or DOTNET_ other than DOTNET_ROOT: settings of the user and proxies.
var nugetDropped = []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
	"XDG_DATA_HOME", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "MIRROR_TOKEN"}

// newNuGetClient returns a client whose only package source is source, with token as the password for it.
func newNuGetClient(t *testing.T, bin, source, token string) *nugetClient {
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
		"DOTNET_CLI_HOME": dir("dotnethome"), "NUGET_PACKAGES": dir("packages"),
		"NUGET_HTTP_CACHE_PATH": dir("httpcache"), "NUGET_PLUGINS_CACHE_PATH": dir("plugins"),
		"NUGET_SCRATCH": dir("scratch"), "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1",
		"DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1", "DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE": "1",
		"DOTNET_GENERATE_ASPNET_CERTIFICATE": "false", "DOTNET_ADD_GLOBAL_TOOLS_TO_PATH": "0",
		// No build server outlives the test, and the messages do not follow the language of the system.
		"MSBUILDDISABLENODEREUSE": "1", "DOTNET_CLI_USE_MSBUILD_SERVER": "0", "DOTNET_CLI_UI_LANGUAGE": "en",
		"MIRROR_TOKEN": token,
	}
	c := &nugetClient{t: t, bin: bin, root: root, config: filepath.Join(root, "nuget.config")}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !nugetDrops(strings.ToUpper(k)) {
			c.env = append(c.env, kv)
		}
	}
	for k, v := range set {
		c.env = append(c.env, k+"="+v)
	}
	// The snippet of the client setup, with allowInsecureConnections: the SDK refuses a source over plain HTTP
	// (NU1302).
	cfg := `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="mirror" value="` + source + `" allowInsecureConnections="true" />
  </packageSources>
  <packageSourceCredentials>
    <mirror>
      <add key="Username" value="token" />
      <add key="ClearTextPassword" value="%MIRROR_TOKEN%" />
    </mirror>
  </packageSourceCredentials>
</configuration>
`
	if err := os.WriteFile(c.config, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	out, ok := c.dotnet(root, "--version")
	major, _, _ := strings.Cut(strings.TrimSpace(out), ".")
	if !ok || major == "" {
		t.Fatalf("dotnet --version: %s", out)
	}
	c.framework = "net" + major + ".0"
	return c
}

func nugetDrops(name string) bool {
	if strings.HasPrefix(name, "NUGET_") || strings.HasPrefix(name, "MSBUILD") ||
		strings.HasPrefix(name, "DOTNET_") && !strings.HasPrefix(name, "DOTNET_ROOT") {
		return true
	}
	for _, d := range nugetDropped {
		if name == d {
			return true
		}
	}
	return false
}

// dotnet runs dotnet with args in dir and returns its output and whether it exited with 0. A run that cannot start
// or hangs ends the test.
func (c *nugetClient) dotnet(dir string, args ...string) (string, bool) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(c.t.Context(), nugetClientTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.bin, args...)
	cmd.Dir, cmd.Env = dir, c.env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(out), true
	case ctx.Err() != nil:
		c.t.Fatalf("dotnet %s did not end in %v:\n%s", strings.Join(args, " "), nugetClientTimeout, out)
	case !errors.As(err, &exit):
		c.t.Fatalf("dotnet %s: %v", strings.Join(args, " "), err)
	}
	return string(out), false
}

// restore restores a new project that references pkg at version, a NuGet version range, into a new packages
// folder, and returns that folder, the output, and whether the run exited with 0. The HTTP cache is skipped, so
// every run asks the mirror.
func (c *nugetClient) restore(pkg, version string) (string, string, bool) {
	c.t.Helper()
	c.runs++
	app := filepath.Join(c.root, fmt.Sprintf("app-%d", c.runs))
	packages := filepath.Join(c.root, fmt.Sprintf("packages-%d", c.runs))
	proj := `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>` + c.framework + `</TargetFramework>
    <OutputType>Library</OutputType>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="` + pkg + `" Version="` + version + `" />
  </ItemGroup>
</Project>
`
	err := errors.Join(os.MkdirAll(app, 0o700), os.WriteFile(filepath.Join(app, "app.csproj"), []byte(proj), 0o600))
	if err != nil {
		c.t.Fatal(err)
	}
	out, ok := c.dotnet(app, "restore", "--configfile", c.config, "--packages", packages, "--no-http-cache")
	return packages, out, ok
}

// restored restores pkg at version and checks that the packages folder holds want with the bytes of nupkg, and the
// SHA-512 that NuGet recorded for it.
func (c *nugetClient) restored(pkg, version, want string, nupkg []byte) {
	c.t.Helper()
	packages, out, ok := c.restore(pkg, version)
	if !ok {
		c.t.Fatalf("dotnet restore of %s %s failed:\n%s", pkg, version, out)
	}
	dir := filepath.Join(packages, pkg, want)
	got, err := os.ReadFile(filepath.Join(dir, pkg+"."+want+".nupkg"))
	if err != nil || !bytes.Equal(got, nupkg) {
		c.t.Errorf("restore of %s %s did not put the upstream %s into the packages folder: %v\n%s", pkg, version,
			want, err, out)
	}
	sum := sha512.Sum512(nupkg)
	recorded, err := os.ReadFile(filepath.Join(dir, pkg+"."+want+".nupkg.sha512"))
	if err != nil || string(recorded) != base64.StdEncoding.EncodeToString(sum[:]) {
		c.t.Errorf("NuGet recorded another hash for %s %s: %v", pkg, want, err)
	}
}

// refused restores pkg at version, expects it to fail, and returns the output.
func (c *nugetClient) refused(pkg, version string) string {
	c.t.Helper()
	_, out, ok := c.restore(pkg, version)
	if ok {
		c.t.Fatalf("dotnet restore of %s %s succeeded, want a refusal:\n%s", pkg, version, out)
	}
	return out
}

// TestNuGetClientThroughMirror restores packages with the real dotnet through a mirror started in the test, with a
// fake NuGet V3 feed as its upstream. The pull token reaches dotnet as the environment variable of the nuget.config
// that the client setup shows, and dotnet sends it with HTTP Basic after the 401 of the mirror.
func TestNuGetClientThroughMirror(t *testing.T) {
	bin, err := exec.LookPath("dotnet")
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("dotnet is not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	var inner http.Handler
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	w := nupkgWorld{nugetWorld{t}}
	e := newE2E(t, "nuget", w, func(s *config.Settings) { s.Repository.PublicURL = front.URL })
	inner = clientAddress(e.port.Config.Handler)
	c := newNuGetClient(t, bin, front.URL+"/nuget/main/index.json", e.token)
	t.Run("old served, young hidden and blocked", func(t *testing.T) { nugetClientCooldown(t, e, c, w) })
	t.Run("changed hash blocked", func(t *testing.T) { nugetClientChangedHash(t, e, c, w) })
}

func nugetClientCooldown(t *testing.T, e *e2e, c *nugetClient, w nupkgWorld) {
	c.t = t
	pkg := "demo"
	c1 := w.content(pkg, "1.0.0", "a")
	w.publish(e.up, pkg, []release{{"1.0.0", old, c1, false}, {"1.1.0", young, w.content(pkg, "1.1.0", "b"), false}})
	// The newest version of the upstream is the young one; the floating version takes the newest the mirror lists.
	c.restored(pkg, "*", "1.0.0", c1)
	if out := c.refused(pkg, "[1.1.0]"); !strings.Contains(out, "NU1102") {
		t.Errorf("the young version is not missing from the list:\n%s", out)
	}
	e.want(w.file(pkg, "1.1.0"), http.StatusForbidden, "cooldown-active")
	if n := e.up.count(w.source(pkg, "1.1.0")); n != 0 {
		t.Errorf("the young package was fetched %d times", n)
	}
	if !e.auditHas(audit.PackageServe, "ok", pkg) || !e.auditHas(audit.PackageBlock, "cooldown-active", pkg) {
		t.Error("the audit log misses the serve or the block")
	}
}

// nugetClientChangedHash restores a package, then the catalog states other bytes with their hash for the same
// version, and the mirror, which lost its copy, fetches again. The version list does not carry the hash, so dotnet
// still picks the version, and the mirror refuses the package with 403.
func nugetClientChangedHash(t *testing.T, e *e2e, c *nugetClient, w nupkgWorld) {
	c.t = t
	pkg := "swap"
	c1 := w.content(pkg, "1.0.0", "a")
	w.publish(e.up, pkg, []release{{"1.0.0", old, c1, false}})
	c.restored(pkg, "1.0.0", "1.0.0", c1)
	e.removeBlobs()
	w.publish(e.up, pkg, []release{{"1.0.0", old, w.content(pkg, "1.0.0", "evil"), false}})
	if out := c.refused(pkg, "1.0.0"); !strings.Contains(out, "403") {
		t.Errorf("the changed package is not refused with 403:\n%s", out)
	}
	if !e.auditHas(audit.PackageBlock, "hash-mismatch", pkg) {
		t.Error("the audit log has no block hash-mismatch")
	}
}
