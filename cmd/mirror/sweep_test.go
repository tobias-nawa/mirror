// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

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

// TestSweepsRunTheScrub checks that the node runs the scrub with the sweeps: the first pass runs at once and
// finishes, and a node without a storage folder logs that the scrub cannot start.
func TestSweepsRunTheScrub(t *testing.T) {
	n, log := alertNode(t)
	var err error
	if n.accounts, err = auth.NewManager(n.st, auth.DefaultSettings(), service.AuthAudit(log)); err != nil {
		t.Fatal(err)
	}
	finished := func() bool {
		p, err := n.st.ScrubProgress(context.Background())
		return err == nil && !p.LastFinishedAt.IsZero()
	}
	n.startSweeps()
	deadline := time.Now().Add(10 * time.Second)
	for !finished() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if err := n.stopSweeps(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !finished() {
		t.Error("the first pass of the scrub did not finish")
	}

	logs := &syncLog{}
	n.log = slog.New(slog.NewTextHandler(logs, nil))
	n.blobs = nil
	n.startSweeps()
	if err := n.stopSweeps(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "the scrub cannot start") {
		t.Errorf("log = %q", logs.String())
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
