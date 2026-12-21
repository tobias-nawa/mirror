// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/service/cache"
)

// readyTimeout bounds the database check of one /readyz request. A load balancer checks every few seconds and waits
// a few seconds for the answer; a database that takes longer than one second for a ping is not ready to serve.
const readyTimeout = time.Second

// FeedState is a Feed that also says when its data was last read. Ready needs it: a Feed without it, or none, never
// makes the node ready, because every version would be blocked with feed-unavailable. FeedOf implements it.
type FeedState interface {
	// LastRead returns the time of the last successful feed read, or the zero time when the feed was never read.
	LastRead(ctx context.Context) (time.Time, error)
}

// Ready reports whether this node may serve now, the answer of /readyz (decision 0040,
// docs/concepts/06-architecture.md): the core is not closed, the database answers, and the feed data is at most
// feed.max_age old, as check 3 of the policy demands. Otherwise every request would end in a block or an error.
func (c *Core) Ready() bool {
	if c.closed.Load() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), readyTimeout)
	defer cancel()
	if err := c.st.Ping(ctx); err != nil {
		return false
	}
	fs, ok := c.feed.(FeedState)
	if !ok {
		return false
	}
	read, err := fs.LastRead(ctx)
	if err != nil || read.IsZero() {
		return false
	}
	age := c.now().Sub(read)
	return age >= 0 && age <= c.state.Load().feedMaxAge
}

// Close stops new downloads and waits for the running ones until ctx ends; then it cancels them, and writes the
// serves that wait. Call it after the ports stopped and before the database and the storage folder close, so no
// download writes into a closed store. After Close the core starts no download.
func (c *Core) Close(ctx context.Context) error {
	c.closed.Store(true)
	return errors.Join(c.flights.close(ctx), c.uses.Final(ctx))
}

// RunUses writes the serves of blobs every cache.FlushInterval until ctx ends (docs/concepts/09-storage-and-cache.md,
// "Read path", step 6). The node runs it next to its other sweeps; onErr gets each failed write.
func (c *Core) RunUses(ctx context.Context, onErr func(error)) {
	c.uses.Run(ctx, cache.FlushInterval, onErr)
}

// RunCleanup runs a cleanup run at once and then every cache.CleanupInterval until ctx ends
// (docs/concepts/09-storage-and-cache.md, "Eviction"). The node runs it next to its other sweeps; onErr gets each failed run.
func (c *Core) RunCleanup(ctx context.Context, onErr func(error)) {
	c.evictor.Loop(ctx, cache.CleanupInterval, onErr)
}

// Evictor returns the cleanup runs of the node, for an eviction on request; nil for a nil Core, a node without one.
func (c *Core) Evictor() *cache.Evictor {
	if c == nil {
		return nil
	}
	return c.evictor
}

// fullState is the state of storage-full on this node. mu orders a raise and a clear, so a clear never ends an
// alert that a failed store raised after the clear checked the time.
type fullState struct {
	mu sync.Mutex
	// active is set while storage-full may be active; it starts set, so the first store after a start clears an
	// alert that an earlier run of the node left.
	active bool
	// failed is the time of the last failed store, and raised the time of the last raise.
	failed, raised time.Time
}

// raiseEvery is the least time between two raises of storage-full. On a full disk every download fails to store,
// and each raise writes to the database; once a minute keeps the alert active at the cost of one write.
const raiseEvery = time.Minute

// storageFull raises storage-full about the limit s names (docs/concepts/12-alerts-and-metrics.md), at most once
// per raiseEvery. Without an alert state it logs the alert.
func (c *Core) storageFull(ctx context.Context, s alerts.Subject) {
	now := c.now()
	c.full.mu.Lock()
	defer c.full.mu.Unlock()
	c.full.failed, c.full.active = now, true
	if now.Sub(c.full.raised) < raiseEvery {
		return
	}
	c.full.raised = now
	if c.alerts == nil {
		c.logger.Error("alert: the cache limits cannot be met; files are served without being stored",
			"alert", codeStorageFull, "setting", s.Setting, "mirror", s.Mirror)
		return
	}
	_ = c.alerts.Raise(context.WithoutCancel(ctx), alerts.Event{Kind: codeStorageFull, Subject: s})
}

// fullHold is how long after the last failed store storage-full stays, so a disk at its limit, where stores fail
// and pass by turns, keeps one alert (docs/concepts/12-alerts-and-metrics.md).
const fullHold = 10 * time.Minute

// storedAgain clears storage-full once a file was stored at least fullHold after the last failed store.
func (c *Core) storedAgain(ctx context.Context) {
	if c.alerts == nil {
		return
	}
	c.full.mu.Lock()
	defer c.full.mu.Unlock()
	if !c.full.active || c.now().Sub(c.full.failed) < fullHold {
		return
	}
	if err := c.alerts.ClearExcept(context.WithoutCancel(ctx), codeStorageFull, nil); err != nil {
		c.logger.Error("the alert storage-full cannot be cleared", "error", logErr(err))
		return
	}
	c.full.active, c.full.raised = false, time.Time{}
}
