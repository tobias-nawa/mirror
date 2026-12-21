// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"testing"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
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
