// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"crypto/rand"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/gomod"
	"github.com/tobias-nawa/mirror/internal/gosumdb"
	"github.com/tobias-nawa/mirror/internal/store"
)

// sumdbServer is a checksum database of x/mod that logs the record goSums holds for a module version on its first
// lookup, behind a counter of its requests.
type sumdbServer struct {
	srv      *httptest.Server
	vkey     string
	requests atomic.Int32
	down     atomic.Bool
}

func newSumdbServer(t *testing.T, sums *goSums) *sumdbServer {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, "sum.test")
	if err != nil {
		t.Fatal(err)
	}
	ts := sumdb.NewTestServer(skey, func(path, vers string) ([]byte, error) {
		sums.mu.Lock()
		defer sums.mu.Unlock()
		r, ok := sums.records[path+"@"+vers]
		if !ok {
			return nil, fs.ErrNotExist
		}
		return []byte(r), nil
	})
	s := &sumdbServer{vkey: vkey}
	h := sumdb.NewServer(ts)
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests.Add(1)
		if s.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

// reader returns a reader of the database with a state of its own.
func (s *sumdbServer) reader(t *testing.T) *gosumdb.DB {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "db", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	d, err := gosumdb.New(gosumdb.Options{State: st, Client: s.srv.Client(), URL: s.srv.URL,
		Keys: []string{s.vkey}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// swapSums is the gomod.Sums of the adapter; a test replaces the reader behind it.
type swapSums struct{ cur atomic.Pointer[gosumdb.DB] }

func (s *swapSums) Lookup(ctx context.Context, module, version string) ([]byte, error) {
	return s.cur.Load().Lookup(ctx, module, version)
}

// sumdbWorld is the Go world with the reader of the checksum database in place of the fake Sums.
type sumdbWorld struct {
	goWorld
	reader *swapSums
}

func (w sumdbWorld) adapter(*fakeUpstream) ecosystem.Adapter {
	return gomod.New(gomod.Options{Sums: w.reader})
}

func newSumdbWorld(t *testing.T) (sumdbWorld, *sumdbServer) {
	gw := newGoWorld(t)
	srv := newSumdbServer(t, gw.sums)
	w := sumdbWorld{goWorld: gw, reader: &swapSums{}}
	w.reader.cur.Store(srv.reader(t))
	return w, srv
}

// TestServiceGoChecksumDatabase checks decision 0042 through the core: a module is served only with a verified
// record, a private module is never looked up, a database that is down blocks with hash-missing, and a verified
// record that differs from the hash record blocks with hash-mismatch.
func TestServiceGoChecksumDatabase(t *testing.T) {
	t.Run("verified record", func(t *testing.T) {
		w, srv := newSumdbWorld(t)
		e := newE2E(t, "go", w, nil)
		pkg, v := w.pkg("demo"), w.version("1.0.0")
		w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "a"), false}})
		e.want(w.file(pkg, v), http.StatusOK, "")
		e.want(pkg+"/@v/"+v+".mod", http.StatusOK, "module "+pkg)
		if srv.requests.Load() == 0 {
			t.Error("the checksum database was not asked")
		}
	})
	t.Run("private module", func(t *testing.T) {
		w, srv := newSumdbWorld(t)
		e := newE2E(t, "go", w, func(s *config.Settings) {
			s.Types["go"] = &config.TypeSettings{PrivateNamespaces: []string{"example.com/corp"}}
			s.Mirrors["main"].Policy.ServePrivateNamespaces = []string{"example.com/corp"}
		})
		pkg, v := w.pkg("corp"), w.version("1.0.0")
		w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "a"), false}})
		e.want(w.file(pkg, v), http.StatusOK, "")
		if n := srv.requests.Load(); n != 0 {
			t.Errorf("%d requests to the checksum database for a private module", n)
		}
	})
	t.Run("database down", func(t *testing.T) {
		w, srv := newSumdbWorld(t)
		e := newE2E(t, "go", w, nil)
		pkg, v := w.pkg("demo"), w.version("1.0.0")
		w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "a"), false}})
		srv.down.Store(true)
		e.want(w.file(pkg, v), http.StatusForbidden, "hash-missing")
		if e.up.count(w.source(pkg, v)) != 0 {
			t.Error("a file without a verified record was fetched")
		}
	})
	t.Run("other hash than the hash record", func(t *testing.T) {
		w, _ := newSumdbWorld(t)
		e := newE2E(t, "go", w, nil)
		pkg, v := w.pkg("demo"), w.version("1.0.0")
		w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "a"), false}})
		e.want(w.file(pkg, v), http.StatusOK, "")
		// Another database states another hash for the zip.
		w.sums.mu.Lock()
		rec := w.sums.records[pkg+"@"+v]
		zipLine, _, _ := strings.Cut(rec, "\n")
		w.sums.records[pkg+"@"+v] = strings.Replace(rec, zipLine, pkg+" "+v+" h1:"+strings.Repeat("A", 43)+"=", 1)
		w.sums.mu.Unlock()
		w.reader.cur.Store(newSumdbServer(t, w.sums).reader(t))
		e.want(w.file(pkg, v), http.StatusForbidden, "hash-mismatch")
	})
}
