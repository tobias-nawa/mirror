// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro/apt"
	"github.com/tobias-nawa/mirror/internal/store"
)

// openNode returns a node with an open database in a temp folder and the default settings.
func openNode(t *testing.T) *node {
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
	bs, err := blob.Open(filepath.Join(dir, "storage"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bs.Close() })
	return &node{log: slog.New(slog.NewTextHandler(io.Discard, nil)), live: config.NewLive(config.Defaults()), st: st, blobs: bs,
		nodeID: "node-1", paths: dataPaths{database: filepath.Join(dir, "db", "mirror.db")}}
}

func TestOpenCoreErrors(t *testing.T) {
	n := openNode(t)
	n.nodeID = "Not An Id"
	if err := n.openCore(startOptions{}); err == nil || !strings.Contains(err.Error(), "node id") {
		t.Errorf("a bad node id: %v", err)
	}
	n = openNode(t)
	// The config check refuses this upstream; the client refuses it again.
	n.settings().Mirrors["npmjs"] = &config.Mirror{Type: "npm", Upstream: "http://registry.example/"}
	if err := n.openCore(startOptions{}); err == nil || !strings.Contains(err.Error(), "mirrors.npmjs") {
		t.Errorf("a plain HTTP upstream: %v", err)
	}
}

func TestOpenPortsErrors(t *testing.T) {
	for name, edit := range map[string]func(*config.Settings){
		"port":         func(s *config.Settings) { s.Repository.Port = 0 },
		"no addresses": func(s *config.Settings) { s.Repository.Addresses = nil },
	} {
		t.Run(name, func(t *testing.T) {
			n := openNode(t)
			if err := n.openCore(startOptions{}); err != nil {
				t.Fatal(err)
			}
			edit(n.settings())
			if err := n.openPorts(true); err == nil || !strings.Contains(err.Error(), "repository") {
				t.Errorf("openPorts = %v, want an error for the repository port", err)
			}
		})
	}
}

func TestFirstStartErrors(t *testing.T) {
	n := openNode(t)
	n.paths.database = filepath.Join(t.TempDir(), "missing", "mirror.db")
	if err := n.firstStart(); err == nil || !strings.Contains(err.Error(), setupCodeFile) {
		t.Errorf("a setup code in a missing folder: %v", err)
	}
	if err := n.st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.firstStart(); err == nil {
		t.Error("a closed database gives no error")
	}
}

// The index log of the APT adapter keeps the paths per mirror and upstream in the database, and a failed write is
// logged, not returned.
func TestAPTIndexLog(t *testing.T) {
	n := openNode(t)
	var logged bytes.Buffer
	l := aptIndexLog{st: n.st, log: slog.New(slog.NewTextHandler(&logged, nil))}
	ctx := t.Context()
	p := apt.IndexPath{Dir: "dists/trixie/main/binary-amd64/", Path: "dists/trixie/main/binary-amd64/Packages",
		Used: true}
	l.Record(ctx, "debian", "https://deb.example/", p, 10)
	got, err := l.Paths(ctx, "debian", "https://deb.example/", 10)
	if err != nil || len(got) != 1 || got[0] != p {
		t.Errorf("Paths = %+v, %v", got, err)
	}
	if got, err := l.Paths(ctx, "debian", "https://other.example/", 10); err != nil || len(got) != 0 {
		t.Errorf("Paths of another upstream = %+v, %v", got, err)
	}
	l.Record(ctx, "debian", "", apt.IndexPath{Path: "Packages"}, 10)
	if !strings.Contains(logged.String(), "was not stored") {
		t.Errorf("a failed write was not logged: %q", logged.String())
	}
}
