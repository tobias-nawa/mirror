// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
)

// sweeper runs the sweep of sessions that are over: started with the node, stopped before the database closes.
type sweeper struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// startSweeps starts the sweep of sessions every 5 minutes. The first sweep runs at once, so the sessions of local
// accounts end at a start with auth.local_accounts off.
func (n *node) startSweeps() {
	ctx, cancel := context.WithCancel(context.Background())
	s := &sweeper{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		// The error comes from the database, never from a request.
		n.accounts.RunSweeps(ctx, func(err error) { n.log.Error("the sweep of sessions failed", "error", err) })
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
		return fmt.Errorf("the sweep of sessions did not stop in time: %w", ctx.Err())
	}
}
