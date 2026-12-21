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

const aptIndex = "dists/trixie/main/binary-amd64/Packages.gz"

// aptWorld is an archive at the top of the upstream. Only newE2E uses it: an APT mirror has no cooldown, so the
// shared scenarios do not apply.
type aptWorld struct{ t *testing.T }

func (w aptWorld) adapter(*fakeUpstream) ecosystem.Adapter { return newAPT(w.t) }
func (aptWorld) pkg(short string) string                   { return short }
func (aptWorld) version(v string) string                   { return v + "-1" }
func (aptWorld) meta(string) string                        { return "dists/trixie/InRelease" }
func (aptWorld) content(pkg, v, seed string) []byte {
	return []byte("deb " + pkg + " " + v + " " + seed)
}
func (aptWorld) file(pkg, v string) string {
	return aptPackage{name: pkg, version: v}.filename()
}
func (w aptWorld) source(pkg, v string) string { return "/" + w.file(pkg, v) }

func (aptWorld) publish(u *fakeUpstream, pkg string, rs []release) {
	pkgs := make([]aptPackage, 0, len(rs))
	for _, r := range rs {
		pkgs = append(pkgs, aptPackage{name: pkg, version: r.version, content: r.content})
	}
	aptArchive(u, "", pkgs, aptOptions{})
}

func TestServiceWithAPT(t *testing.T) {
	w := aptWorld{t}
	demo := aptPackage{name: "demo", version: "1.0-1", content: []byte("deb demo")}
	t.Run("metadata, index, and package served", func(t *testing.T) {
		e := newE2E(t, "apt", w, nil)
		inRelease := aptArchive(e.up, "", []aptPackage{demo, {name: "lib-x", version: "2:3.1~rc1-2+deb13u1",
			content: []byte("lib")}}, aptOptions{})
		if got := e.want("dists/trixie/InRelease", http.StatusOK, ""); got != string(inRelease) {
			t.Errorf("InRelease differs from the upstream: %s", got)
		}
		e.want(aptIndex, http.StatusOK, "")
		if got := e.want(demo.filename(), http.StatusOK, ""); got != string(demo.content) {
			t.Error("the package differs from the upstream file")
		}
		e.want("pool/main/l/lib-x/lib-x_2:3.1~rc1-2+deb13u1_all.deb", http.StatusOK, "lib")
		if n, m := e.up.count("/"+aptIndex), byHashReads(e.up); n != 1 || m != 1 {
			t.Errorf("the index was served %d times and read by hash %d times, want 1 and 1", n, m)
		}
		e.want("dists/trixie/Release.gpg", http.StatusNotFound, "not-found")
		if !e.auditHas(audit.PackageServe, "ok", "demo") || !e.auditHas(audit.PackageServe, "ok", "dists") {
			t.Error("the audit log misses a serve")
		}
	})
	t.Run("by-hash and Release", func(t *testing.T) {
		e := newE2E(t, "apt", w, nil)
		aptArchive(e.up, "debian/", []aptPackage{demo}, aptOptions{release: true})
		rel := e.want("debian/dists/trixie/Release", http.StatusOK, "SHA512:")
		e.want("debian/dists/trixie/Release.gpg", http.StatusOK, "PGP SIGNATURE")
		sum := strings.Fields(rel[strings.Index(rel, "SHA256:"):])[4]
		e.want("debian/dists/trixie/main/binary-amd64/by-hash/SHA256/"+sum, http.StatusOK, "")
		e.want("debian/"+demo.filename(), http.StatusForbidden, "hash-missing")
		e.want("debian/"+demo.filename(), http.StatusForbidden, "hash-missing")
	})
	t.Run("changed upstream hash", func(t *testing.T) {
		e := newE2E(t, "apt", w, nil)
		aptArchive(e.up, "", []aptPackage{demo}, aptOptions{})
		e.want(aptIndex, http.StatusOK, "")
		e.want(demo.filename(), http.StatusOK, "")
		evil := demo
		evil.content = []byte("evil")
		aptArchive(e.up, "", []aptPackage{evil}, aptOptions{})
		e.want(aptIndex, http.StatusOK, "")
		e.want(demo.filename(), http.StatusForbidden, "hash-mismatch")
	})
	t.Run("file differs from the index", func(t *testing.T) {
		e := newE2E(t, "apt", w, nil)
		bad := demo
		bad.listed = []byte("good")
		aptArchive(e.up, "", []aptPackage{bad}, aptOptions{})
		e.want(aptIndex, http.StatusOK, "")
		e.want(demo.filename(), http.StatusBadGateway, "download-mismatch")
	})
	t.Run("unlisted files blocked", func(t *testing.T) { aptUnlisted(t, newE2E(t, "apt", w, nil), demo) })
	t.Run("index refused", func(t *testing.T) { aptRefused(t, newE2E(t, "apt", w, nil), demo) })
	t.Run("deny list", func(t *testing.T) {
		e := newE2E(t, "apt", w, func(s *config.Settings) {
			s.Mirrors["main"].Policy.Deny = []config.Rule{{Package: "demo", Version: "1.0-1", Reason: "incident"}}
		})
		aptArchive(e.up, "", []aptPackage{demo}, aptOptions{})
		e.want(aptIndex, http.StatusOK, "")
		e.want(demo.filename(), http.StatusForbidden, "deny-list")
	})
}

// aptUnlisted: a file that no verified index names is blocked unfetched, under a fixed name, and leaves no sight.
func aptUnlisted(t *testing.T, e *e2e, demo aptPackage) {
	aptArchive(e.up, "", []aptPackage{demo}, aptOptions{})
	e.up.set("/pool/main/o/other/other_1_all.deb", []byte("x"), old)
	e.up.set("/dists/trixie/main/binary-amd64/Packages.bz2", []byte("x"), old)
	// Before a client fetched an index, mirror knows no package.
	e.want(demo.filename(), http.StatusForbidden, "hash-missing")
	e.want(aptIndex, http.StatusOK, "")
	e.want("pool/main/o/other/other_1_all.deb", http.StatusForbidden, "hash-missing")
	e.want("dists/trixie/main/binary-amd64/Packages.bz2", http.StatusForbidden, "hash-missing")
	e.want("readme.txt", http.StatusNotFound, "not-found")
	for _, p := range []string{"/pool/main/o/other/other_1_all.deb", "/dists/trixie/main/binary-amd64/Packages.bz2",
		"/" + demo.filename()} {
		if n := e.up.count(p); n != 0 {
			t.Errorf("the unlisted file %s was fetched %d times", p, n)
		}
	}
	if !e.auditHas(audit.PackageBlock, "hash-missing", "dists") || e.auditHas(audit.PackageBlock,
		"hash-missing", "other") {
		t.Error("the block of the unlisted package is not logged under the fixed name")
	}
	for _, s := range [][2]string{{"other", "0:1"}, {"dists", "0:0"}} {
		seen, err := e.st.VersionSighted(context.Background(), "apt", s[1], s[0])
		if err != nil || seen {
			t.Errorf("sight of %s %s = %v, %v", s[0], s[1], seen, err)
		}
	}
}

// aptRefused: an index that mirror cannot read or check refuses every package it would name.
func aptRefused(t *testing.T, e *e2e, demo aptPackage) {
	aptArchive(e.up, "a/", []aptPackage{demo}, aptOptions{xzOnly: true})
	e.want("a/dists/trixie/main/binary-amd64/Packages.xz", http.StatusOK, "not xz")
	e.want("a/"+demo.filename(), http.StatusBadGateway, "format-unsupported")
	aptArchive(e.up, "b/", []aptPackage{demo}, aptOptions{header: "Valid-Until: Thu, 01 Jan 2026 00:00:00 UTC\n"})
	e.want("b/"+aptIndex, http.StatusBadGateway, "upstream-unavailable: the upstream Release file expired")
}
