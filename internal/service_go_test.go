// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/archive"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/gomod"
	"github.com/tobias-nawa/mirror/internal/store"
)

// goSums is a checksum database with one record per module version, as the core reads it after it verified it.
type goSums struct {
	mu      sync.Mutex
	records map[string]string
}

func (s *goSums) Lookup(_ context.Context, module, version string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[module+"@"+version]
	if !ok {
		return nil, ecosystem.ErrNotFound
	}
	return []byte(r), nil
}

// goWorld is a module proxy (https://go.dev/ref/mod#goproxy-protocol) and its checksum database.
type goWorld struct {
	t    *testing.T
	sums *goSums
}

func newGoWorld(t *testing.T) goWorld {
	return goWorld{t: t, sums: &goSums{records: map[string]string{}}}
}

func (w goWorld) adapter(*fakeUpstream) ecosystem.Adapter {
	return gomod.New(gomod.Options{Sums: w.sums})
}
func (goWorld) pkg(short string) string             { return "example.com/" + short }
func (goWorld) version(v string) string             { return "v" + v }
func (goWorld) meta(pkg string) string              { return pkg + "/@v/list" }
func (goWorld) file(pkg, version string) string     { return pkg + "/@v/" + version + ".zip" }
func (w goWorld) source(pkg, version string) string { return "/" + w.file(pkg, version) }

// content is a module zip of pkg at version with one source file.
func (w goWorld) content(pkg, version, seed string) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, body := range map[string]string{"go.mod": "module " + pkg + "\n", "a.go": "package a // " + seed} {
		f, err := zw.Create(pkg + "@" + version + "/" + name)
		if err != nil {
			w.t.Fatal(err)
		}
		if _, err := f.Write([]byte(body)); err != nil {
			w.t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		w.t.Fatal(err)
	}
	return b.Bytes()
}

// publish writes the list, the .info, .mod, and .zip of each version, and a checksum database record that
// matches the zip.
func (w goWorld) publish(u *fakeUpstream, pkg string, rs []release) {
	var list strings.Builder
	for _, r := range rs {
		list.WriteString(r.version + "\n")
		at := "/" + pkg + "/@v/" + r.version
		u.set(at+".info", []byte(`{"Version":"`+r.version+`","Time":"`+r.published.UTC().Format(time.RFC3339)+
			`"}`), time.Time{})
		mod := []byte("module " + pkg + "\n")
		u.set(at+".mod", mod, time.Time{})
		u.set(at+".zip", r.content, time.Time{})
		zipHash, err := archive.GoZipHash(context.Background(), bytes.NewReader(r.content), int64(len(r.content)),
			pkg, r.version, archive.DefaultLimits())
		if err != nil {
			w.t.Fatal(err)
		}
		w.sums.mu.Lock()
		w.sums.records[pkg+"@"+r.version] = pkg + " " + r.version + " h1:" + zipHash + "\n" +
			pkg + " " + r.version + "/go.mod h1:" + archive.GoModHash(sha256.Sum256(mod)) + "\n"
		w.sums.mu.Unlock()
	}
	u.set("/"+pkg+"/@v/list", []byte(list.String()), time.Time{})
}

func TestServiceWithGo(t *testing.T) {
	t.Parallel()
	runScenarios(t, "go", newGoWorld(t), "example.com/corp")
	// A module in a private namespace that this mirror serves has no checksum database record: its first download
	// decides the hash record (decision 0042), and later bytes that differ are blocked.
	t.Run("first download of a private module", func(t *testing.T) {
		w := newGoWorld(t)
		e := newE2E(t, "go", w, func(s *config.Settings) {
			s.Types["go"] = &config.TypeSettings{PrivateNamespaces: []string{"example.com/corp"}}
			s.Mirrors["main"].Policy.ServePrivateNamespaces = []string{"example.com/corp"}
		})
		pkg, v := w.pkg("corp"), w.version("1.0.0")
		w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "a"), false}})
		w.sums.mu.Lock()
		clear(w.sums.records)
		w.sums.mu.Unlock()
		e.want(w.file(pkg, v), http.StatusOK, "")
		rec, err := e.st.HashRecord(context.Background(), store.HashKey{Type: "go", Package: pkg, Version: v,
			File: w.file(pkg, v)})
		if err != nil || rec.Source != store.FromFirstDownload || rec.TypeHashAlg != "h1" {
			t.Fatalf("hash record = %+v, %v", rec, err)
		}
		e.removeBlobs()
		e.up.set(w.source(pkg, v), w.content(pkg, v, "evil"), time.Time{})
		e.want(w.file(pkg, v), http.StatusForbidden, "hash-mismatch")
		if !e.auditHas(audit.PackageFirstDownload, "", pkg) || !e.auditHas(audit.PackageBlock, "hash-mismatch", pkg) {
			t.Error("the audit log misses the first download or the block")
		}
	})
	t.Run("public module without a record", func(t *testing.T) {
		w := newGoWorld(t)
		e := newE2E(t, "go", w, nil)
		pkg, v := w.pkg("demo"), w.version("1.0.0")
		w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "a"), false}})
		w.sums.mu.Lock()
		clear(w.sums.records)
		w.sums.mu.Unlock()
		e.want(w.file(pkg, v), http.StatusForbidden, "hash-missing")
		if e.up.count(w.source(pkg, v)) != 0 {
			t.Error("a file without a hash was fetched")
		}
	})
}
