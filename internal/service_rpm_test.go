// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// rpmWorld is a repository at the top of the upstream. Only newE2E uses it: an RPM mirror has no cooldown, so the
// shared scenarios do not apply.
type rpmWorld struct{ t *testing.T }

func (w rpmWorld) adapter(*fakeUpstream) ecosystem.Adapter { return newRPM(w.t) }
func (rpmWorld) pkg(short string) string                   { return short }
func (rpmWorld) version(v string) string                   { return v }
func (rpmWorld) meta(string) string                        { return "repodata/repomd.xml" }
func (rpmWorld) content(pkg, v, seed string) []byte {
	return []byte("rpm " + pkg + " " + v + " " + seed)
}
func (rpmWorld) file(pkg, v string) string     { return "Packages/" + pkg + "-" + v + "-1.noarch.rpm" }
func (w rpmWorld) source(pkg, v string) string { return "/" + w.file(pkg, v) }

func (rpmWorld) publish(u *fakeUpstream, pkg string, rs []release) {
	pkgs := make([]rpmPackage, 0, len(rs))
	for _, r := range rs {
		pkgs = append(pkgs, rpmPackage{name: pkg, version: r.version, release: "1", content: r.content})
	}
	rpmRepo(u, "", pkgs, rpmRepoOptions{})
}

func TestServiceWithRPM(t *testing.T) {
	w := rpmWorld{t}
	t.Run("metadata and packages served", func(t *testing.T) {
		e := newE2E(t, "rpm", w, nil)
		c := w.content("demo", "1.0.0", "a")
		repomd := rpmRepo(e.up, "", []rpmPackage{{name: "demo", version: "1.0.0", release: "1", content: c},
			{name: "lib_x", version: "2.0", release: "3.fc44", content: []byte("lib")}}, rpmRepoOptions{})
		if got := e.want("repodata/repomd.xml", http.StatusOK, ""); got != string(repomd) {
			t.Errorf("repomd.xml differs from the upstream: %s", got)
		}
		primary := rpmPrimaryPath(t, "", repomd)
		e.want(primary, http.StatusOK, "")
		if got := e.want(w.file("demo", "1.0.0"), http.StatusOK, ""); got != string(c) {
			t.Errorf("the package differs from the upstream file")
		}
		e.want("Packages/lib_x-2.0-3.fc44.noarch.rpm", http.StatusOK, "lib")
		if n := e.up.count("/" + primary); n != 2 {
			t.Errorf("the package list was fetched %d times, want 2: once served, once read", n)
		}
		e.want("repodata/repomd.xml.key", http.StatusNotFound, "not-found")
		sig := "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n"
		e.up.set("/repodata/repomd.xml.asc", []byte(sig), old)
		if got := e.want("repodata/repomd.xml.asc", http.StatusOK, ""); got != sig {
			t.Errorf("the signature differs from the upstream: %q", got)
		}
		e.want("repodata/../Packages/x.rpm", http.StatusNotFound, "not-found")
		e.want("Packages/readme.txt", http.StatusNotFound, "not-found")
		if !e.auditHas(audit.PackageServe, "ok", "demo") || !e.auditHas(audit.PackageServe, "ok", "repodata") {
			t.Error("the audit log misses a serve")
		}
	})
	t.Run("changed upstream hash", func(t *testing.T) {
		e := newE2E(t, "rpm", w, nil)
		w.publish(e.up, "demo", []release{{"1.0.0", old, w.content("demo", "1.0.0", "a"), false}})
		e.want(w.file("demo", "1.0.0"), http.StatusOK, "")
		w.publish(e.up, "demo", []release{{"1.0.0", old, w.content("demo", "1.0.0", "evil"), false}})
		e.want(w.file("demo", "1.0.0"), http.StatusForbidden, "hash-mismatch")
		if !e.auditHas(audit.PackageBlock, "hash-mismatch", "demo") {
			t.Error("the audit log has no block hash-mismatch")
		}
	})
	t.Run("file differs from the package list", func(t *testing.T) {
		e := newE2E(t, "rpm", w, nil)
		rpmRepo(e.up, "", []rpmPackage{{name: "demo", version: "1.0.0", release: "1",
			content: []byte("evil"), listed: []byte("good")}}, rpmRepoOptions{})
		e.want(w.file("demo", "1.0.0"), http.StatusBadGateway, "download-mismatch")
	})
	t.Run("unlisted files blocked", func(t *testing.T) { rpmUnlisted(t, newE2E(t, "rpm", w, nil)) })
	t.Run("private namespace", func(t *testing.T) {
		e := newE2E(t, "rpm", w, func(s *config.Settings) {
			s.Types["rpm"] = &config.TypeSettings{PrivateNamespaces: []string{"corp-*"}}
		})
		rpmRepo(e.up, "", []rpmPackage{{name: "corp-tools", version: "1", release: "1", content: []byte("c")}},
			rpmRepoOptions{})
		e.want("Packages/corp-tools-1-1.noarch.rpm", http.StatusForbidden, "private-namespace")
		if n := e.up.count("/Packages/corp-tools-1-1.noarch.rpm"); n != 0 {
			t.Errorf("the private package was fetched %d times", n)
		}
	})
	t.Run("repository below the top", func(t *testing.T) { rpmNested(t, newE2E(t, "rpm", w, nil)) })
	t.Run("package list refused", func(t *testing.T) { rpmRefused(t, newE2E(t, "rpm", w, nil)) })
}

// rpmNested serves a repository three folders down, with packages two folders below it, as Fedora lays one out.
func rpmNested(t *testing.T, e *e2e) {
	const root = "fedora/44/x86_64/"
	rpmRepo(e.up, root, []rpmPackage{
		{name: "demo", version: "1.0.0", release: "1", content: []byte("a"), href: "Packages/d/demo-1.0.0-1.noarch.rpm"},
		{name: "dash", version: "2", release: "1", content: []byte("b"), href: "Packages/d/dash-2-1.noarch.rpm"},
	}, rpmRepoOptions{})
	e.want(root+"Packages/d/demo-1.0.0-1.noarch.rpm", http.StatusOK, "a")
	e.want(root+"Packages/d/dash-2-1.noarch.rpm", http.StatusOK, "b")
	// A folder without repomd.xml is passed over after its second 404.
	e.want(root+"Packages/d/demo-1.0.0-1.noarch.rpm", http.StatusOK, "a")
	for _, dir := range []string{root + "Packages/d/", root + "Packages/"} {
		if n := e.up.count("/" + dir + "repodata/repomd.xml"); n != 2 {
			t.Errorf("%s was asked %d times for repomd.xml, want 2", dir, n)
		}
	}
	// The package list is read once; the second request finds it in memory.
	if n := rpmPrimaryHits(e); n != 1 {
		t.Errorf("the package list was fetched %d times, want 1", n)
	}
	// A package too deep below the nearest repository is not looked up there.
	e.up.set("/"+root+"a/b/c/d/e/x-1-1.noarch.rpm", []byte("x"), old)
	e.want(root+"a/b/c/d/e/x-1-1.noarch.rpm", http.StatusForbidden, "hash-missing")
}

// rpmPrimaryHits returns how often the upstream was asked for any package list.
func rpmPrimaryHits(e *e2e) int {
	e.up.mu.Lock()
	defer e.up.mu.Unlock()
	n := 0
	for p, c := range e.up.hits {
		if strings.HasSuffix(p, "-primary.xml.gz") {
			n += c
		}
	}
	return n
}

// rpmRefused: a package list that mirror cannot read or check refuses every package of its repository.
func rpmRefused(t *testing.T, e *e2e) {
	w := e.w
	pk := []rpmPackage{{name: "demo", version: "1.0.0", release: "1", content: []byte("a")}}
	rpmRepo(e.up, "a/", pk, rpmRepoOptions{openSum: strings.Repeat("0", 64)})
	rpmRepo(e.up, "b/", pk, rpmRepoOptions{ext: ".zst"})
	rpmRepo(e.up, "c/", pk, rpmRepoOptions{ext: ".xz"})
	rpmRepo(e.up, "d/", pk, rpmRepoOptions{ext: ".zck"})
	rpmRepo(e.up, "e/", pk, rpmRepoOptions{ext: "plain"})
	e.want("a/"+w.file("demo", "1.0.0"), http.StatusBadGateway, "upstream-unavailable")
	e.want("b/"+w.file("demo", "1.0.0"), http.StatusBadGateway, "format-unsupported: the upstream compresses "+
		"this index with zstd")
	e.want("c/"+w.file("demo", "1.0.0"), http.StatusBadGateway, "format-unsupported")
	e.want("d/"+w.file("demo", "1.0.0"), http.StatusBadGateway, "format-unsupported")
	e.want("e/"+w.file("demo", "1.0.0"), http.StatusOK, "a")
}

// rpmUnlisted: a file that no verified list names is blocked unfetched, under a fixed name, and leaves no sight.
func rpmUnlisted(t *testing.T, e *e2e) {
	w := e.w
	rpmRepo(e.up, "", []rpmPackage{{name: "demo", version: "1.0.0", release: "1", content: []byte("a")},
		{name: "far", version: "1", release: "1", content: []byte("b"), base: "https://elsewhere.example/"}},
		rpmRepoOptions{})
	e.want(w.file("demo", "1.0.0"), http.StatusOK, "a")
	e.up.set("/Packages/other-1.0-1.noarch.rpm", []byte("x"), old)
	e.up.set("/repodata/extra.xml.gz", []byte("x"), old)
	e.want("Packages/other-1.0-1.noarch.rpm", http.StatusForbidden, "hash-missing")
	e.want("Packages/far-1-1.noarch.rpm", http.StatusForbidden, "hash-missing")
	e.want("repodata/extra.xml.gz", http.StatusForbidden, "hash-missing")
	for _, p := range []string{"/Packages/other-1.0-1.noarch.rpm", "/Packages/far-1-1.noarch.rpm",
		"/repodata/extra.xml.gz"} {
		if n := e.up.count(p); n != 0 {
			t.Errorf("the unlisted file %s was fetched %d times", p, n)
		}
	}
	// No name or version of the client's path reaches the audit log or the sights.
	if !e.auditHas(audit.PackageBlock, "hash-missing", "repodata") || e.auditHas(audit.PackageBlock,
		"hash-missing", "other") {
		t.Error("the block of the unlisted package is not logged under the fixed name")
	}
	for _, s := range [][2]string{{"other", "0:1.0-1"}, {"repodata", "0:0"}, {"demo", "0:1.0.0-1"}} {
		seen, err := e.st.VersionSighted(context.Background(), "rpm", s[1], s[0])
		if err != nil || seen != (s[0] == "demo") {
			t.Errorf("sight of %s %s = %v, %v", s[0], s[1], seen, err)
		}
	}
}
