// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"sync"

	"github.com/tobias-nawa/mirror/internal/service/scrub"
)

// sweeper runs the sweeps of the node: of the sessions that are over, of the alerts, which writes the alerts held
// in memory and deletes the ones past alerts.keep_ended, and the scrub of the stored files. Started with the node,
// stopped before the database and the storage folder close.
type sweeper struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// startSweeps starts the sweep of sessions every 5 minutes and the sweep of the alerts every alertSweepInterval.
// The first sweeps run at once, so the sessions of local accounts end at a start with auth.local_accounts off.
func (n *node) startSweeps() {
	ctx, cancel := context.WithCancel(context.Background())
	s := &sweeper{cancel: cancel, done: make(chan struct{})}
	var wg sync.WaitGroup
	wg.Go(func() {
		// The error comes from the database, never from a request.
		n.accounts.RunSweeps(ctx, func(err error) { n.log.Error("the sweep of sessions failed", "error", err) })
	})
	if n.alerts != nil {
		wg.Go(func() {
			// The error comes from the database, never from a request.
			n.alerts.Run(ctx, alertSweepInterval, func(err error) {
				n.log.Error("the sweep of the alerts failed", "error", err)
			})
		})
	}
	if job, err := n.scrubJob(); err != nil {
		n.log.Error("the scrub cannot start", "error", err)
	} else {
		wg.Go(func() { _ = job.Run(ctx) })
	}
	go func() {
		wg.Wait()
		close(s.done)
	}()
	n.sweeps = s
}

// scrubJob builds the scrub of the storage folder with the settings in force, so a reload changes the next pass.
func (n *node) scrubJob() (*scrub.Job, error) {
	return scrub.New(scrub.Options{Blobs: n.blobs, Store: n.st, Alerts: n.alerts, Audit: n.audit, Logger: n.log,
		Settings: func() scrub.Settings {
			var s scrub.Settings
			c := n.settings().Cache
			if c.ScrubInterval != nil {
				s.Interval = *c.ScrubInterval
			}
			if c.ScrubRate != nil {
				s.Rate = int64(*c.ScrubRate)
			}
			return s
		}})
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
