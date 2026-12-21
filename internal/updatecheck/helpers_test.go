// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updatecheck

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/release"
	"github.com/tobias-nawa/mirror/internal/release/releasetest"
	"github.com/tobias-nawa/mirror/internal/releasefiles"
	"github.com/tobias-nawa/mirror/internal/store"
)

var now = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// env is a node with a database, alerts, and a release page served by a test server.
type env struct {
	t      *testing.T
	st     *store.Store
	log    *audit.Log
	alerts *alerts.Alerts
	signer releasetest.Signer
	logs   *bytes.Buffer

	mu       sync.Mutex
	files    releasetest.Files
	status   int
	requests int
	srv      *httptest.Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	key := filepath.Join(filepath.Dir(dir), "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	log, err := audit.New(ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	a, err := alerts.New(alerts.Options{Store: st, Audit: log, Node: "node-1", Now: func() time.Time { return now },
		Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, log: log, alerts: a, signer: releasetest.NewSigner(), logs: &bytes.Buffer{},
		status: http.StatusOK}
	e.srv = httptest.NewServer(http.HandlerFunc(e.serve))
	t.Cleanup(e.srv.Close)
	return e
}

// serve answers releases/latest/download/<name> from files.
func (e *env) serve(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.requests++
	if r.Header.Get("User-Agent") != "mirror" || r.URL.RawQuery != "" || len(r.Cookies()) != 0 {
		http.Error(w, "the request names the installation", http.StatusBadRequest)
		return
	}
	if e.status != http.StatusOK {
		w.WriteHeader(e.status)
		return
	}
	name, ok := strings.CutPrefix(r.URL.Path, "/releases/latest/download/")
	data, found := e.files[name]
	if !ok || !found {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(data)
}

// publish puts a release signed with the main key on the page, with a timestamp issued an hour ago.
func (e *env) publish(version string, seq uint64, published time.Time) {
	e.set(e.signer.Folder(releasetest.Release{Version: version, Sequence: seq, Published: published, Schema: 1,
		Files: map[string][]byte{"mirror_" + version + "_linux_amd64": []byte("program")}}, now.Add(-time.Hour)))
}

func (e *env) set(files releasetest.Files) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.files = files
}

func (e *env) setStatus(code int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.status = code
}

func (e *env) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.requests
}

// checker returns a check of the node that runs version, with a cooldown of 3 days.
func (e *env) checker(running string, floor uint64) *Checker {
	e.t.Helper()
	keys := e.signer.Keys()
	c, err := New(Options{Store: e.st, Alerts: e.alerts,
		Source: releasefiles.Online{Client: e.srv.Client(), Base: e.srv.URL + "/releases"},
		Check: func(in release.Input, st release.State, req release.Request) (release.Result, error) {
			return release.CheckWith(keys, in, st, req)
		},
		Running: running, Floor: floor, Cooldown: func() time.Duration { return 72 * time.Hour },
		Now: func() time.Time { return now }, Logger: slog.New(slog.NewTextHandler(e.logs, nil)), Minute: 600})
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// once runs a check and fails the test on an error.
func (e *env) once(c *Checker) store.UpdateCheck {
	e.t.Helper()
	u, err := c.Once(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

// active returns the active alerts as "kind" or "kind version".
func (e *env) active() []string {
	e.t.Helper()
	views, _, err := e.alerts.Active(context.Background(), 100)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, v := range views {
		s := v.Kind
		if v.Subject.Version != "" {
			s += " " + v.Subject.Version
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// wantActive fails the test unless the active alerts are want.
func (e *env) wantActive(want ...string) {
	e.t.Helper()
	slices.Sort(want)
	if got := e.active(); !slices.Equal(got, want) {
		e.t.Errorf("active alerts %q, want %q", got, want)
	}
}
