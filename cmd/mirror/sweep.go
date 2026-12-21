// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"sync"
)

// sweeper runs the sweeps of the node: of the sessions that are over; of the serves of blobs, which writes the
// serve times held in memory; the cleanup run of the cache, which evicts by the cache limits; and of the alerts, which writes the alerts held in memory and deletes the ones past
// alerts.keep_ended. Started with the node, stopped before the database
// closes.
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
	if n.core != nil {
		wg.Go(func() {
			// The error comes from the database, never from a request.
			n.core.RunUses(ctx, func(err error) { n.log.Error("the record of served blobs failed", "error", err) })
		})
		wg.Go(func() {
			// The error comes from the database or the storage folder, never from a request.
			n.core.RunCleanup(ctx, func(err error) { n.log.Error("the cleanup run of the cache failed", "error", err) })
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
