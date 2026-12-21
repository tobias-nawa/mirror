// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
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

// TestOCIRoutes: the OCI mirrors and the default mirror come from the settings in force, and a new value is read
// at once.
func TestOCIRoutes(t *testing.T) {
	s := config.Defaults()
	s.Mirrors = map[string]*config.Mirror{"hub": {Type: "oci"}, "npmjs": {Type: "npm"}}
	live := config.NewLive(s)
	r := ociRoutes{live}
	if !r.IsOCIMirror("hub") || r.IsOCIMirror("npmjs") || r.IsOCIMirror("none") || r.DefaultOCIMirror() != "" {
		t.Errorf("routes of %+v", s.Mirrors)
	}
	next := *s
	next.Types = map[string]*config.TypeSettings{"oci": {DefaultMirror: "hub"}}
	live.Store(&next)
	if r.DefaultOCIMirror() != "hub" {
		t.Error("the default mirror of the new settings")
	}
	next.Types = nil
	if r.DefaultOCIMirror() != "" {
		t.Error("settings without types")
	}
}
