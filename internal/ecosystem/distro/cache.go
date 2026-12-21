// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"context"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// ErrBusy is the error of a build that finds the queue of builds full.
var ErrBusy = &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable,
	Msg: "mirror is reading other package lists now; retry in a minute"}

// CacheOptions bound a Cache.
type CacheOptions struct {
	// MaxWeight bounds the weight of all kept values. One value may weigh more; it is then the only one kept.
	MaxWeight int64
	// MaxBuilds bounds the builds that run at once, over all keys; MaxQueued the builds that wait for a turn. A
	// build beyond both fails with ErrBusy.
	MaxBuilds, MaxQueued int
	// Timeout bounds a build whose first caller has no deadline.
	Timeout time.Duration
}

// Cache holds values that are costly to build, such as the parsed index of a repository, keyed by the checksum of
// what they were built from. Each key is built once: concurrent callers of one key share the build. A build runs
// on a context of its own with the deadline of its first caller, so a caller that leaves does not fail the others.
// The weight of all values is bounded; a new value evicts the least recently used ones. A failed build is not kept.
type Cache[V any] struct {
	opts    CacheOptions
	slots   chan struct{}
	mu      sync.Mutex
	entries map[string]*cacheEntry[V]
	weight  int64
	tick    int64
	queued  int
}

type cacheEntry[V any] struct {
	done   chan struct{}
	val    V
	weight int64
	err    error
	used   int64
}

// NewCache returns an empty cache with the bounds of opts.
func NewCache[V any](opts CacheOptions) *Cache[V] {
	return &Cache[V]{opts: opts, slots: make(chan struct{}, max(opts.MaxBuilds, 1)),
		entries: map[string]*cacheEntry[V]{}}
}

// Get returns the value of key, and builds it with build when the cache does not hold it. build returns the value
// and its weight. A caller whose ctx ends while it waits gets the error of ctx; the build goes on.
func (c *Cache[V]) Get(ctx context.Context, key string, build func(context.Context) (V, int64, error)) (V, error) {
	c.mu.Lock()
	e, ok := c.entries[key]
	if !ok {
		e = &cacheEntry[V]{done: make(chan struct{})}
		c.entries[key] = e
	}
	c.tick++
	e.used = c.tick
	c.mu.Unlock()
	if !ok {
		bctx, cancel := c.buildContext(ctx)
		go func() {
			defer cancel()
			c.run(bctx, key, e, build)
		}()
	}
	select {
	case <-e.done:
		return e.val, e.err
	case <-ctx.Done():
		var zero V
		return zero, context.Cause(ctx)
	}
}

// buildContext returns a context with the values of ctx and its deadline, or Timeout without one, that does not
// end when ctx is canceled.
func (c *Cache[V]) buildContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if d, ok := ctx.Deadline(); ok {
		return context.WithDeadline(context.WithoutCancel(ctx), d)
	}
	return context.WithTimeout(context.WithoutCancel(ctx), c.opts.Timeout)
}

// run waits for a turn, builds the value of e, and keeps it when the build passed.
func (c *Cache[V]) run(ctx context.Context, key string, e *cacheEntry[V], build func(context.Context) (V, int64,
	error)) {
	if err := c.acquire(ctx); err != nil {
		e.err = err
	} else {
		e.val, e.weight, e.err = build(ctx)
		<-c.slots
	}
	c.mu.Lock()
	if e.err != nil {
		delete(c.entries, key)
	} else {
		c.weight += e.weight
		c.evict(key)
	}
	c.mu.Unlock()
	close(e.done)
}

// acquire waits for one of MaxBuilds turns, as one of at most MaxQueued builds that wait.
func (c *Cache[V]) acquire(ctx context.Context) error {
	select {
	case c.slots <- struct{}{}:
		return nil
	default:
	}
	c.mu.Lock()
	if c.queued >= c.opts.MaxQueued {
		c.mu.Unlock()
		return ErrBusy
	}
	c.queued++
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.queued--
		c.mu.Unlock()
	}()
	select {
	case c.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// Peek returns the value of key when it is built and kept, without building it.
func (c *Cache[V]) Peek(key string) (V, bool) {
	c.mu.Lock()
	e, ok := c.entries[key]
	c.mu.Unlock()
	var zero V
	if !ok {
		return zero, false
	}
	select {
	case <-e.done:
		return e.val, e.err == nil
	default:
		return zero, false
	}
}

// evict drops the least recently used built values other than keep until the weight is within the bound.
func (c *Cache[V]) evict(keep string) {
	for c.weight > c.opts.MaxWeight {
		oldest, key := int64(-1), ""
		for k, e := range c.entries {
			if k == keep || !isDone(e.done) {
				continue
			}
			if oldest < 0 || e.used < oldest {
				oldest, key = e.used, k
			}
		}
		if key == "" {
			return
		}
		c.weight -= c.entries[key].weight
		delete(c.entries, key)
	}
}

func isDone(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
