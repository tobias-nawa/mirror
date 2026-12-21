// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package scrub

import (
	"bytes"
	"context"
	"crypto/sha256"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/store"
)

// fixture is a node with a database, a storage folder, alert state, and a scrub job.
type fixture struct {
	st    *store.Store
	blobs *blob.Store
	dir   string
	al    *alerts.Alerts
	log   *audit.Log
	set   Settings
	// recorded holds the findings that Record was called with; onRecord, when set, runs in Record.
	mu       sync.Mutex
	recorded []blob.Finding
	onRecord func(blob.Finding) error
	job      *Job
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	key := filepath.Join(root, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(root, "data", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &fixture{st: st, dir: filepath.Join(root, "storage"), set: Settings{Interval: time.Hour, Rate: 1 << 40}}
	if f.blobs, err = blob.Open(f.dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.blobs.Close() })
	if f.log, err = audit.New(context.Background(), st, "node-1"); err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.DiscardHandler)
	if f.al, err = alerts.New(alerts.Options{Store: st, Audit: f.log, Node: "node-1", Logger: quiet}); err != nil {
		t.Fatal(err)
	}
	f.job, err = New(Options{Blobs: f.blobs, Store: st, Alerts: f.al, Audit: f.log, Logger: quiet, Record: f.record,
		Settings: func() Settings {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.set
		}})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) record(_ context.Context, fd blob.Finding) error {
	f.mu.Lock()
	f.recorded = append(f.recorded, fd)
	on := f.onRecord
	f.mu.Unlock()
	if on != nil {
		return on(fd)
	}
	return nil
}

func (f *fixture) settings(s Settings) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.set = s
}

func (f *fixture) findings() []blob.Finding {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]blob.Finding(nil), f.recorded...)
}

// put stores content as a blob, with a hash record for npm package p version 1.0.0 when p is not empty.
func (f *fixture) put(t *testing.T, content, p string) blob.Digest {
	t.Helper()
	want := sha256.Sum256([]byte(content))
	d, err := blob.DigestFromBytes(want[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.blobs.Write(bytes.NewReader([]byte(content)), blob.WriteOptions{MaxSize: 1 << 20,
		Expect: d}); err != nil {
		t.Fatal(err)
	}
	if p == "" {
		return d
	}
	rec := store.HashRecord{HashKey: store.HashKey{Type: "npm", Package: p, Version: "1.0.0", File: p + ".tgz"},
		SHA256: want, Size: int64(len(content)), FirstSeen: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Source: store.FromUpstream}
	if err := f.st.WriteAgreed(context.Background(), func(a *store.Agreed) error {
		return a.PutHashRecord(context.Background(), rec)
	}); err != nil {
		t.Fatal(err)
	}
	return d
}

// damage replaces the content of the blob d on disk.
func (f *fixture) damage(t *testing.T, d blob.Digest) {
	t.Helper()
	p := filepath.Join(f.dir, "blobs", "sha256", d.String()[:2], d.String())
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("bit rot of "+d.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) progress(t *testing.T) store.ScrubProgress {
	t.Helper()
	p, err := f.st.ScrubProgress(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// active returns the active alerts by kind.
func (f *fixture) active(t *testing.T) map[string][]alerts.View {
	t.Helper()
	views, _, err := f.al.Active(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]alerts.View{}
	for _, v := range views {
		out[v.Kind] = append(out[v.Kind], v)
	}
	return out
}

// runUntil runs the job until done reports true or 10 seconds pass, then stops it and waits for it.
func (f *fixture) runUntil(t *testing.T, done func() bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- f.job.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for !done() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-ended; err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !done() {
		t.Fatal("the job did not reach the expected state in time")
	}
}
