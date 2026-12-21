// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// alertNode is a node with a database, an audit log, and the alert state.
func alertNode(t *testing.T) (*node, *audit.Log) {
	t.Helper()
	n := openNode(t)
	log, err := audit.New(context.Background(), n.st, n.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.openAlerts(log); err != nil {
		t.Fatal(err)
	}
	return n, log
}

func activeAlerts(t *testing.T, n *node) []alerts.View {
	t.Helper()
	v, _, err := n.alerts.Active(context.Background(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestDefaultOpenedIsStored checks that each opened setting raises a stored default-opened linked to its
// config.start entry, a port as a node alert, and that a start without the setting clears it.
func TestDefaultOpenedIsStored(t *testing.T) {
	n, log := alertNode(t)
	s, err := config.Load("m.toml", []byte(everyOpener))
	if err != nil {
		t.Fatal(err)
	}
	n.live = config.NewLive(s)
	ctx := context.Background()
	if err := n.auditOpeners(ctx, log); err != nil {
		t.Fatal(err)
	}
	n.clearClosed(ctx, s)
	checkOpenedAlerts(t, n, len(s.Opened()))
	n.live = config.NewLive(config.Defaults())
	ended, cancel := context.WithCancel(ctx)
	cancel()
	n.clearClosed(ended, n.settings())
	if got := activeAlerts(t, n); len(got) != len(s.Opened()) {
		t.Errorf("a clear that failed cleared %d alerts", len(s.Opened())-len(got))
	}
	n.clearClosed(ctx, n.settings())
	if got := activeAlerts(t, n); len(got) != 0 {
		t.Errorf("%d alerts after a start without the settings", len(got))
	}
	// The sweep reads alerts.keep_ended of the settings in force and keeps the alerts that just ended.
	if deleted, err := n.alerts.Sweep(ctx); err != nil || deleted != 0 {
		t.Errorf("sweep: %d, %v", deleted, err)
	}
}

// checkOpenedAlerts checks that want alerts default-opened are active, each linked to its entry, and that the
// alert of a port is a node alert.
func checkOpenedAlerts(t *testing.T, n *node, want int) {
	t.Helper()
	got := activeAlerts(t, n)
	if len(got) != want {
		t.Fatalf("%d alerts, want one for each of the %d opened settings", len(got), want)
	}
	ports := 0
	for _, v := range got {
		if v.Kind != alertDefaultOpened || v.EntryNode != n.nodeID || v.EntrySeq == 0 || v.Subject.Setting == "" {
			t.Errorf("alert %+v", v)
		}
		if v.Subject.Port != "" {
			ports++
			if v.Scope != alerts.NodeScope {
				t.Errorf("the alert of port %s is a %s alert", v.Subject.Port, v.Scope)
			}
		}
	}
	if ports == 0 {
		t.Error("no alert names a port")
	}
}

// TestNodeAlertHooks checks the hooks of the Go checksum database and the local socket: a raise and a clear each.
func TestNodeAlertHooks(t *testing.T) {
	n, _ := alertNode(t)
	for _, c := range []struct {
		kind         string
		raise, clear func()
	}{
		{"checksum-database-unavailable", func() { n.sumsAlert("checksum-database-unavailable", true) },
			func() { n.sumsAlert("checksum-database-unavailable", false) }},
		{alertLocalSocket, n.localStopped, n.localOpened},
	} {
		c.raise()
		if got := activeAlerts(t, n); len(got) != 1 || got[0].Kind != c.kind || got[0].Node != n.nodeID {
			t.Fatalf("%s: active %+v", c.kind, got)
		}
		c.clear()
		if got := activeAlerts(t, n); len(got) != 0 {
			t.Errorf("%s: active after the clear %+v", c.kind, got)
		}
	}
}

// TestSweepsRunTheAlerts checks that the node starts the sweep of the alerts with the sweep of sessions: a raise
// held in memory is written at once, and stopSweeps stops both.
func TestSweepsRunTheAlerts(t *testing.T) {
	n, log := alertNode(t)
	var err error
	if n.accounts, err = auth.NewManager(n.st, auth.DefaultSettings(), service.AuthAudit(log)); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if err := n.alerts.Raise(ended, alerts.Event{Kind: "local-socket-unavailable"}); err == nil {
		t.Fatal("a raise with an ended context was written")
	}
	n.startSweeps()
	deadline := time.Now().Add(10 * time.Second)
	for len(activeAlerts(t, n)) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if err := n.stopSweeps(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := activeAlerts(t, n); len(got) != 1 {
		t.Errorf("active alerts after the first sweep: %d, want the one held in memory", len(got))
	}
	if n.sweeps != nil {
		t.Error("the sweeps are still set after the stop")
	}
}

// TestFeedLogsWithoutAlerts checks that the feed of a node without the alert state logs its alerts itself.
func TestFeedLogsWithoutAlerts(t *testing.T) {
	n, log := alertNode(t)
	n.alerts = nil
	var logs bytes.Buffer
	n.log = slog.New(slog.NewTextHandler(&logs, nil))
	n.settings().Mirrors["npmjs"] = &config.Mirror{Type: "npm", Upstream: "https://registry.npmjs.org/"}
	f, err := n.openFeed(log, startOptions{feedURL: "http://a b"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Update(context.Background()); err == nil {
		t.Fatal("an update with a broken address succeeded")
	}
	if !strings.Contains(logs.String(), "alert=feed-update-failed") {
		t.Errorf("log = %q, want the alert line of the feed", logs.String())
	}
}

// TestSweepsFail checks that a sweep that fails is logged and the next one runs, that stopSweeps gives up when its
// context ends, and that the alert state needs the node id.
func TestSweepsFail(t *testing.T) {
	n, log := alertNode(t)
	var err error
	if n.accounts, err = auth.NewManager(n.st, auth.DefaultSettings(), service.AuthAudit(log)); err != nil {
		t.Fatal(err)
	}
	logs := &syncLog{}
	n.log = slog.New(slog.NewTextHandler(logs, nil))
	if err := n.st.Close(); err != nil {
		t.Fatal(err)
	}
	n.startSweeps()
	deadline := time.Now().Add(10 * time.Second)
	for !(strings.Contains(logs.String(), "sweep of sessions failed") &&
		strings.Contains(logs.String(), "sweep of the alerts failed")) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if err := n.stopSweeps(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "sweep of the alerts failed") {
		t.Errorf("log = %q", logs.String())
	}
	n.sweeps = &sweeper{cancel: func() {}, done: make(chan struct{})}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if err := n.stopSweeps(ended); err == nil {
		t.Error("stopSweeps waited past its context")
	}
	n.nodeID = ""
	if err := n.openAlerts(log); err == nil {
		t.Error("an alert state without a node id")
	}
}

// syncLog is a log buffer that the goroutines of the sweeps write to.
type syncLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncLog) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncLog) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// TestShutdownLate checks that a stop whose context ends reports each part that did not stop: a port that a reload
// closed, the feed updater, and the sweeps, and still closes the database.
func TestShutdownLate(t *testing.T) {
	n := openNode(t)
	n.draining = []chan struct{}{make(chan struct{})}
	n.updater = &feedRunner{cancel: func() {}, done: make(chan struct{})}
	n.sweeps = &sweeper{cancel: func() {}, done: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := n.shutdown(ctx)
	for _, want := range []string{"ports that a reload closed", "feed", "sweeps did not stop"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("shutdown: %v, want %q", err, want)
		}
	}
}

// TestSweepsRunTheCleanup checks that the node starts the cleanup runs of the cache with its sweeps: the first run
// removes a blob that no mirror uses.
func TestSweepsRunTheCleanup(t *testing.T) {
	n := openNode(t)
	if err := n.openCore(startOptions{feed: notListed{}}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	data := []byte("no use")
	sum := sha256.Sum256(data)
	want, err := blob.DigestFromBytes(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := n.blobs.Write(bytes.NewReader(data), blob.WriteOptions{MaxSize: 64, Expect: want})
	if err != nil {
		t.Fatal(err)
	}
	err = errors.Join(n.st.RecordStoredBlob(ctx, store.BlobServe{Mirror: "npmjs", SHA256: d.String(),
		Size: int64(len(data)), At: time.Now()}), n.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		_, err := a.AuditLog().Cache().EndUse(ctx, "npmjs", d.String())
		return err
	}))
	if err != nil {
		t.Fatal(err)
	}
	n.startSweeps()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if unused, err := n.st.UnusedBlobs(ctx); err == nil && len(unused) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := n.stopSweeps(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := n.blobs.Open(ctx, d); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the blob without a use after the first cleanup run: %v", err)
	}
}
