// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"time"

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

// RunCleanup runs a cleanup run every cache.CleanupInterval until ctx ends (docs/concepts/09-storage-and-cache.md,
// "Eviction"). The node runs it next to its other sweeps; onErr gets each failed run.
func (c *Core) RunCleanup(ctx context.Context, onErr func(error)) {
	c.evictor.Loop(ctx, cache.CleanupInterval, onErr)
}

// Evictor returns the cleanup runs of the node, for an eviction on request.
func (c *Core) Evictor() *cache.Evictor { return c.evictor }
