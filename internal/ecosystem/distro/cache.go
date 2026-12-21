// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"context"
	"sync"
	"time"
)

// Cache holds values that are costly to build, such as the parsed index of a repository, keyed by the checksum of
// what they were built from. Each key is built once: concurrent callers of one key wait for the first. The weight of
// all values is bounded; a new value evicts the least recently used ones. A failed build is not kept.
type Cache[V any] struct {
	mu        sync.Mutex
	entries   map[string]*cacheEntry[V]
	maxWeight int64
	weight    int64
	tick      int64
}

type cacheEntry[V any] struct {
	done   chan struct{}
	val    V
	weight int64
	err    error
	used   int64
}

// NewCache returns a cache whose values weigh at most maxWeight together. One value may weigh more; it is then the
// only one kept.
func NewCache[V any](maxWeight int64) *Cache[V] {
	return &Cache[V]{entries: map[string]*cacheEntry[V]{}, maxWeight: maxWeight}
}

// Get returns the value of key, and builds it with build when the cache does not hold it. build returns the value
// and its weight. A caller whose ctx ends while it waits for another build gets the error of ctx.
func (c *Cache[V]) Get(ctx context.Context, key string, build func() (V, int64, error)) (V, error) {
	c.mu.Lock()
	e, ok := c.entries[key]
	if !ok {
		e = &cacheEntry[V]{done: make(chan struct{})}
		c.entries[key] = e
	}
	c.tick++
	e.used = c.tick
	c.mu.Unlock()
	if ok {
		select {
		case <-e.done:
			return e.val, e.err
		case <-ctx.Done():
			var zero V
			return zero, context.Cause(ctx)
		}
	}
	e.val, e.weight, e.err = build()
	c.mu.Lock()
	if e.err != nil {
		delete(c.entries, key)
	} else {
		c.weight += e.weight
		c.evict(key)
	}
	c.mu.Unlock()
	close(e.done)
	return e.val, e.err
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
	for c.weight > c.maxWeight {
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

// Absent remembers, for a while, the keys of things the upstream does not have, such as a folder without
// repository metadata, so that a request does not ask for them again. It holds at most max keys; when it is full,
// it forgets every key.
type Absent struct {
	mu   sync.Mutex
	keys map[string]time.Time
	ttl  time.Duration
	max  int
}

// NewAbsent returns an empty set whose keys expire after ttl.
func NewAbsent(ttl time.Duration, max int) *Absent {
	return &Absent{keys: map[string]time.Time{}, ttl: ttl, max: max}
}

// Add remembers key from now on.
func (a *Absent) Add(key string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.keys) >= a.max {
		clear(a.keys)
	}
	a.keys[key] = now.Add(a.ttl)
}

// Has reports whether key was added less than the lifetime ago.
func (a *Absent) Has(key string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	until, ok := a.keys[key]
	if ok && !now.Before(until) {
		delete(a.keys, key)
		return false
	}
	return ok
}
