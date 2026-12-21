// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// alertSweepInterval is how often the node writes the alerts held in memory and deletes the alerts that ended
// more than alerts.keep_ended ago. Starting value: a minute keeps an alert that waited for the database out of the
// status for a short time only, and the delete is one indexed query.
const alertSweepInterval = time.Minute

// openAlerts builds the alert state of the node on its audit log.
func (n *node) openAlerts(log *audit.Log) error {
	a, err := alerts.New(alerts.Options{Store: n.st, Audit: log, Node: n.nodeID, Logger: n.log,
		KeepEnded: func() time.Duration { return n.settings().Alerts.KeepEnded }})
	if err != nil {
		return err
	}
	n.alerts = a
	return nil
}

// raiseOpened raises the alert default-opened of o in the transaction of w, which wrote the entry e of o. The kind
// writes no log line of its own: alertOpened logs it with its key after the commit.
func (n *node) raiseOpened(ctx context.Context, w *store.AuditWriter, o config.Opened, e audit.Entry) error {
	_, err := n.alerts.RaiseIn(ctx, w, alerts.Event{Kind: alertDefaultOpened, Subject: service.OpenedSubject(o), Entry: &e})
	return err
}

// clearClosed clears the alert default-opened of every setting that s no longer opens, at the start and after a
// reload. A failure is held in memory and logged by the alert state.
func (n *node) clearClosed(ctx context.Context, s *config.Settings) {
	var keep []alerts.Subject
	for _, o := range s.Opened() {
		keep = append(keep, service.OpenedSubject(o))
	}
	if err := n.alerts.ClearExcept(ctx, alertDefaultOpened, keep); err != nil {
		n.log.Error("the alerts of settings that no longer open a strict default were not cleared",
			"alert", alertDefaultOpened, "error", err)
	}
}

// sumsAlert raises and clears the alerts of the Go checksum database. Raise and Clear log a failure themselves.
func (n *node) sumsAlert(kind string, raised bool) {
	ctx := context.Background()
	if raised {
		_ = n.alerts.Raise(ctx, alerts.Event{Kind: kind})
		return
	}
	_ = n.alerts.Clear(ctx, kind, alerts.Subject{})
}

// The alert of a local socket that stopped until the next start.
const alertLocalSocket = "local-socket-unavailable"

// localStopped raises local-socket-unavailable, when an error stopped the local socket.
func (n *node) localStopped() {
	_ = n.alerts.Raise(context.Background(), alerts.Event{Kind: alertLocalSocket})
}

// localOpened clears local-socket-unavailable of this node, when the local socket opened at the start.
func (n *node) localOpened() {
	_ = n.alerts.Clear(context.Background(), alertLocalSocket, alerts.Subject{})
}

// sweeper runs the sweeps of the node: of the sessions that are over; of the serves of blobs, which writes the
// serve times held in memory; and of the alerts, which writes the alerts held in memory and deletes the ones past
// alerts.keep_ended. Started with the node, stopped before the database closes.
type sweeper struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// startSweeps starts the sweep of sessions every 5 minutes, the sweep of the alerts every alertSweepInterval, and
// with a core the record of served blobs and the cleanup runs of the cache. The first sweeps and the first cleanup
// run run at once, so the sessions of local accounts end at a start with auth.local_accounts off.
func (n *node) startSweeps() {
	ctx, cancel := context.WithCancel(context.Background())
	s := &sweeper{cancel: cancel, done: make(chan struct{})}
	var wg sync.WaitGroup
	wg.Go(func() {
		// The error comes from the database, never from a request.
		n.accounts.RunSweeps(ctx, func(err error) { n.log.Error("the sweep of sessions failed", "error", err) })
	})
	if n.core != nil {
		wg.Go(func() {
			// The error comes from the database, never from a request.
			n.core.RunUses(ctx, func(err error) { n.log.Error("the record of served blobs failed", "error", err) })
		})
		wg.Go(func() {
			// The error comes from the database or the storage folder, never from a request.
			n.core.RunCleanup(ctx, func(err error) { n.log.Error("a cleanup run of the cache failed", "error", err) })
		})
	}
	if n.alerts != nil {
		wg.Go(func() {
			// The error comes from the database, never from a request.
			n.alerts.Run(ctx, alertSweepInterval, func(err error) {
				n.log.Error("the sweep of the alerts failed", "error", err)
			})
		})
	}
	go func() {
		wg.Wait()
		close(s.done)
	}()
	n.sweeps = s
}

// stopSweeps stops the sweep and waits for it until ctx ends.
func (n *node) stopSweeps(ctx context.Context) error {
	s := n.sweeps
	if s == nil {
		return nil
	}
	n.sweeps = nil
	s.cancel()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("the sweeps did not stop in time: %w", ctx.Err())
	}
}
