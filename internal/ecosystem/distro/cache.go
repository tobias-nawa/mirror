// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// ErrBusy is the error of a build that finds the builds of its scope at their limit.
var ErrBusy = &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable,
	Msg: "mirror is reading other package lists of this mirror now; retry in a minute"}

// ErrBuildFailed is the error of a build that panicked. It names no part of the panic, which may hold upstream data.
var ErrBuildFailed = &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable,
	Msg: "mirror failed to read the package list; tell the operator"}

// CacheOptions bound a Cache.
type CacheOptions struct {
	// MaxWeight bounds the weight of all kept values; SetMaxWeight changes it.
	MaxWeight int64
	// MaxBuilds bounds the builds of one scope that run at once, MaxQueued the builds of the scope that wait for a
	// turn. A build beyond both fails with ErrBusy.
	MaxBuilds, MaxQueued int
	// Timeout bounds a build whose first caller has no deadline.
	Timeout time.Duration
	// MinIdle is how long a value stays safe from eviction after its last use, and how long a value that did not
	// fit is refused without a new build.
	MinIdle time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Cache holds values that are costly to build, such as the parsed index of a repository, keyed by the checksum of
// what they were built from. Callers of one key share one build. A build runs on a context of its own with the
// deadline of its first caller, and is canceled when no caller waits for it any more. Builds are limited per scope,
// a mirror, so the requests of one mirror cannot hold up another.
//
// The weight of all values is bounded, and each scope that holds values has a fair share of the bound (see fit).
// When a new value does not fit, it is dropped with an error that wraps ecosystem.ErrIndexFull, and its key is
// refused for MinIdle with the same code but without ErrIndexFull: a full cache does not read a list again on every
// request, and the core raises one alert per list that did not fit, not one per request.
type Cache[V any] struct {
	opts    CacheOptions
	mu      sync.Mutex
	entries map[string]*cacheEntry[V]
	scopes  map[string]*scope
	refused map[string]time.Time
	weight  int64
	// held is the weight of the kept values of each scope; a scope without kept values has no key.
	held map[string]int64
}

type cacheEntry[V any] struct {
	key   string
	scope string // the scope of the build; a value that several scopes use counts for this one
	done  chan struct{}
	// finished is set under mu when the build ended; done closes at the same time.
	finished bool
	val      V
	weight   int64
	err      error
	used     time.Time
	waiters  int
	cancel   context.CancelFunc
}

// scope holds the turns of the builds of one scope.
type scope struct {
	turns   chan struct{}
	pending int // builds that run or wait
}

// NewCache returns an empty cache with the bounds of opts.
func NewCache[V any](opts CacheOptions) *Cache[V] {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	opts.MaxBuilds = max(opts.MaxBuilds, 1)
	return &Cache[V]{opts: opts, entries: map[string]*cacheEntry[V]{}, scopes: map[string]*scope{},
		refused: map[string]time.Time{}, held: map[string]int64{}}
}

// SetMaxWeight changes the bound of the weight; zero or less keeps it. Values already kept stay until they are
// evicted.
func (c *Cache[V]) SetMaxWeight(w int64) {
	if w <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.opts.MaxWeight = w
}

// Get returns the value of key, and builds it with build in the scope scopeKey when the cache does not hold it.
// build returns the value and its weight. A caller whose ctx ends while it waits gets the error of ctx.
func (c *Cache[V]) Get(ctx context.Context, scopeKey, key string, build func(context.Context) (V, int64,
	error)) (V, error) {
	var zero V
	e, err := c.join(ctx, scopeKey, key, build)
	if err != nil {
		return zero, err
	}
	select {
	case <-e.done:
		c.leave(e)
		return e.val, e.err
	case <-ctx.Done():
		c.leave(e)
		return zero, context.Cause(ctx)
	}
}

// join returns the entry of key with the caller counted as a waiter, and starts its build when it is new.
func (c *Cache[V]) join(ctx context.Context, scopeKey, key string, build func(context.Context) (V, int64,
	error)) (*cacheEntry[V], error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.opts.Now()
	if e, ok := c.entries[key]; ok {
		e.waiters++
		e.used = now
		return e, nil
	}
	if until, ok := c.refused[key]; ok && now.Before(until) {
		return nil, c.fullError(nil)
	}
	delete(c.refused, key)
	sc := c.scopes[scopeKey]
	if sc == nil {
		sc = &scope{turns: make(chan struct{}, c.opts.MaxBuilds)}
		c.scopes[scopeKey] = sc
	}
	if sc.pending >= c.opts.MaxBuilds+c.opts.MaxQueued {
		return nil, ErrBusy
	}
	sc.pending++
	bctx, cancel := c.buildContext(ctx)
	e := &cacheEntry[V]{key: key, scope: scopeKey, done: make(chan struct{}), used: now, waiters: 1, cancel: cancel}
	c.entries[key] = e
	go c.run(bctx, scopeKey, sc, key, e, build)
	return e, nil
}

// leave counts a caller out. When it was the last caller of a build that runs, the build is canceled and its entry
// leaves the cache, so a later caller starts a new build.
func (c *Cache[V]) leave(e *cacheEntry[V]) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e.waiters--
	if e.waiters == 0 && !e.finished {
		e.cancel()
		if c.entries[e.key] == e {
			delete(c.entries, e.key)
		}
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

// run waits for a turn of its scope, builds the value of e, and keeps it when the build passed and it fits.
func (c *Cache[V]) run(ctx context.Context, scopeKey string, sc *scope, key string, e *cacheEntry[V],
	build func(context.Context) (V, int64, error)) {
	defer e.cancel()
	select {
	case sc.turns <- struct{}{}:
		e.val, e.weight, e.err = safeBuild(ctx, build)
		<-sc.turns
	case <-ctx.Done():
		e.err = context.Cause(ctx)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	sc.pending--
	if sc.pending == 0 {
		delete(c.scopes, scopeKey)
	}
	// The entry ends under the lock: a caller that leaves at the same time sees it finished, and does not drop a
	// value whose weight is counted.
	e.finished = true
	defer close(e.done)
	switch {
	case c.entries[key] != e:
		// Abandoned by every caller; nobody gets the value.
	case e.err == nil && !c.fit(key, scopeKey, e.weight):
		var zero V
		e.val, e.err = zero, c.fullError(ecosystem.ErrIndexFull)
		c.refused[key] = c.opts.Now().Add(c.opts.MinIdle)
		delete(c.entries, key)
	case e.err != nil:
		delete(c.entries, key)
	default:
		c.weight += e.weight
		c.held[scopeKey] += e.weight
	}
}

// fullError is the refusal of a value that does not fit; err is ecosystem.ErrIndexFull for the build that found it.
func (c *Cache[V]) fullError(err error) error {
	return &ecosystem.Error{Code: ecosystem.CodeSizeLimit, Msg: fmt.Sprintf("the package lists that this node "+
		"keeps in memory reach the limit of %d bytes; tell the operator", c.opts.MaxWeight), Err: err}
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

// safeBuild runs build and turns a panic into ErrBuildFailed, so a bug in one parser cannot stop the process. The
// build runs on a goroutine of its own, where no handler of the server would recover it.
func safeBuild[V any](ctx context.Context, build func(context.Context) (V, int64, error)) (v V, w int64,
	err error) {
	defer func() {
		if recover() != nil {
			var zero V
			v, w, err = zero, 0, ErrBuildFailed
		}
	}()
	return build(ctx)
}
