// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"context"
	"errors"
	"maps"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// clock is a settable time for the cache.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func testCache[V any](weight int64) (*Cache[V], *clock) {
	clk := &clock{t: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}
	return NewCache[V](CacheOptions{MaxWeight: weight, MaxBuilds: 1, MaxQueued: 1, Timeout: time.Minute,
		MinIdle: time.Minute, Now: clk.now}), clk
}

func value[V any](v V, w int64) func(context.Context) (V, int64, error) {
	return func(context.Context) (V, int64, error) { return v, w, nil }
}

func TestCacheBuildsOnce(t *testing.T) {
	c, _ := testCache[string](10)
	var builds atomic.Int32
	release := make(chan struct{})
	build := func(context.Context) (string, int64, error) {
		builds.Add(1)
		<-release
		return "v", 1, nil
	}
	var wg sync.WaitGroup
	got := make([]string, 4)
	for i := range got {
		wg.Go(func() {
			v, err := c.Get(context.Background(), "m", "k", build)
			if err != nil {
				t.Error(err)
			}
			got[i] = v
		})
	}
	for c.waitersOf("k") != len(got) {
		time.Sleep(time.Millisecond)
	}
	if _, ok := c.Peek("k"); ok {
		t.Error("Peek returned a value that is still being built")
	}
	close(release)
	wg.Wait()
	if builds.Load() != 1 || !slices.Equal(got, []string{"v", "v", "v", "v"}) {
		t.Errorf("builds = %d, values %q", builds.Load(), got)
	}
	if v, ok := c.Peek("k"); !ok || v != "v" {
		t.Errorf("Peek = %q, %v", v, ok)
	}
	if _, ok := c.Peek("other"); ok {
		t.Error("Peek found a key that was never built")
	}
}

func TestCacheKeepsNoError(t *testing.T) {
	c, _ := testCache[int](10)
	boom := errors.New("boom")
	if _, err := c.Get(context.Background(), "m", "k", func(context.Context) (int, int64, error) {
		return 0, 0, boom
	}); err != boom {
		t.Fatalf("err = %v", err)
	}
	if _, ok := c.Peek("k"); ok {
		t.Error("a failed build is kept")
	}
	if v, err := c.Get(context.Background(), "m", "k", value(7, 1)); err != nil || v != 7 {
		t.Errorf("second build = %d, %v", v, err)
	}
	plain := NewCache[int](CacheOptions{MaxWeight: 1, Timeout: time.Minute})
	if v, err := plain.Get(context.Background(), "m", "k", value(3, 1)); err != nil || v != 3 {
		t.Errorf("a cache with the default clock = %d, %v", v, err)
	}
}

// A new value evicts the least recently used values that were idle for MinIdle, and never one in recent use.
// A value that does not fit is refused, without a new build, for MinIdle.
func TestCacheEvictsIdle(t *testing.T) {
	c, clk := testCache[int](3)
	ctx := context.Background()
	get := func(k string, w int64) error {
		_, err := c.Get(ctx, "m", k, value(1, w))
		return err
	}
	for _, k := range []string{"a", "b"} {
		if err := get(k, 1); err != nil {
			t.Fatal(err)
		}
	}
	clk.add(2 * time.Minute)
	if err := get("a", 1); err != nil { // a is in use again; b is idle
		t.Fatal(err)
	}
	if err := get("c", 2); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Peek("b"); ok {
		t.Error("the idle value is kept")
	}
	if _, ok := c.Peek("a"); !ok {
		t.Error("a value in recent use was evicted")
	}
	checkFull(t, c, clk)
}

// checkFull checks a cache of weight 3 that holds 3 in recent use: a new value is refused without a new build
// until MinIdle passed.
func checkFull(t *testing.T, c *Cache[int], clk *clock) {
	t.Helper()
	ctx := context.Background()
	get := func(k string, w int64) error {
		_, err := c.Get(ctx, "m", k, value(1, w))
		return err
	}
	err := get("d", 1)
	var ee *ecosystem.Error
	if !errors.Is(err, ecosystem.ErrIndexFull) || !errors.As(err, &ee) || ee.Code != ecosystem.CodeSizeLimit {
		t.Fatalf("a value that does not fit: %v", err)
	}
	built := false
	if _, err := c.Get(ctx, "m", "d", func(context.Context) (int, int64, error) {
		built = true
		return 1, 1, nil
	}); !errors.As(err, &ee) || ee.Code != ecosystem.CodeSizeLimit || errors.Is(err, ecosystem.ErrIndexFull) ||
		built {
		t.Errorf("a refused key is built again at once, or raises the alert again: %v, built %v", err, built)
	}
	c.SetMaxWeight(0) // ignored
	c.SetMaxWeight(4)
	clk.add(2 * time.Minute)
	if err := get("d", 1); err != nil {
		t.Errorf("after MinIdle with room: %v", err)
	}
	if err := get("big", 10); !errors.Is(err, ecosystem.ErrIndexFull) {
		t.Errorf("a value heavier than the bound: %v", err)
	}
	for _, k := range []string{"a", "c"} {
		if _, ok := c.Peek(k); !ok {
			t.Errorf("%s was evicted for a value that cannot fit", k)
		}
	}
}

// A caller that leaves does not end a build that another caller waits for; when the last caller leaves, the build
// is canceled, and the next caller starts a new one.
func TestCacheCallerLeaves(t *testing.T) {
	c, _ := testCache[int](10)
	started := make(chan context.Context, 2)
	release := make(chan struct{})
	build := func(bctx context.Context) (int, int64, error) {
		started <- bctx
		select {
		case <-release:
			return 1, 1, nil
		case <-bctx.Done():
			return 0, 0, bctx.Err()
		}
	}
	ctx1, leave1 := context.WithCancel(context.Background())
	ctx2, leave2 := context.WithCancel(context.Background())
	errs := make(chan error, 2)
	for _, ctx := range []context.Context{ctx1, ctx2} {
		go func() {
			_, err := c.Get(ctx, "m", "k", build)
			errs <- err
		}()
	}
	bctx := <-started
	for c.waitersOf("k") != 2 {
		time.Sleep(time.Millisecond)
	}
	if _, ok := bctx.Deadline(); !ok {
		t.Error("the build has no deadline")
	}
	leave1()
	if err := <-errs; !errors.Is(err, context.Canceled) {
		t.Errorf("the caller that left got %v", err)
	}
	if bctx.Err() != nil {
		t.Fatal("the build ended while a caller still waits")
	}
	leave2()
	<-errs
	select {
	case <-bctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the build runs on with no caller")
	}
	close(release)
	if v, err := c.Get(context.Background(), "m", "k", build); err != nil || v != 1 {
		t.Errorf("a new caller after the build was left: %d, %v", v, err)
	}
	if len(started) != 1 {
		t.Error("the new caller did not start a new build")
	}
}

// The builds of one scope run at most MaxBuilds at once and at most MaxQueued wait; any more fail with ErrBusy,
// and another scope still builds.
func TestCacheBoundsBuildsPerScope(t *testing.T) {
	c, _ := testCache[int](100)
	release := make(chan struct{})
	var running, most atomic.Int32
	slow := func(context.Context) (int, int64, error) {
		n := running.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		<-release
		running.Add(-1)
		return 1, 1, nil
	}
	var wg sync.WaitGroup
	for _, k := range []string{"a", "b"} {
		wg.Go(func() {
			if _, err := c.Get(context.Background(), "m", k, slow); err != nil {
				t.Errorf("%s: %v", k, err)
			}
		})
	}
	for c.pendingOf("m") != 2 {
		time.Sleep(time.Millisecond)
	}
	if _, err := c.Get(context.Background(), "m", "c", slow); err != ErrBusy {
		t.Errorf("a build beyond the queue: %v", err)
	}
	if v, err := c.Get(context.Background(), "other", "d", value(4, 1)); err != nil || v != 4 {
		t.Errorf("another scope is held up: %d, %v", v, err)
	}
	close(release)
	wg.Wait()
	if most.Load() != 1 {
		t.Errorf("%d builds of one scope ran at once, want 1", most.Load())
	}
	if c.pendingOf("m") != 0 || len(c.scopes) != 0 {
		t.Error("the scope is kept after its builds")
	}
}

// A build that waits for a turn ends when its deadline passes.
func TestCacheQueuedDeadline(t *testing.T) {
	c, _ := testCache[int](100)
	release := make(chan struct{})
	defer close(release)
	go func() {
		_, _ = c.Get(context.Background(), "m", "a", func(context.Context) (int, int64, error) {
			<-release
			return 1, 1, nil
		})
	}()
	for c.pendingOf("m") != 1 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := c.Get(ctx, "m", "b", value(1, 1)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a queued build whose deadline passed: %v", err)
	}
}

func (c *Cache[V]) waitersOf(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[key]; ok {
		return e.waiters
	}
	return 0
}

func (c *Cache[V]) pendingOf(scope string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sc, ok := c.scopes[scope]; ok {
		return sc.pending
	}
	return 0
}

// checkWeights checks that the weight counters match the kept values.
func checkWeights[V any](t *testing.T, c *Cache[V]) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	total, held := int64(0), map[string]int64{}
	for _, e := range c.entries {
		if e.finished {
			total += e.weight
			held[e.scope] += e.weight
		}
	}
	if total != c.weight || !maps.Equal(held, c.held) {
		t.Fatalf("weight %d, held %v; the kept values weigh %d, by scope %v", c.weight, c.held, total, held)
	}
}

// Many callers that join and leave builds at random keep the weight equal to the kept values.
func TestCacheWeightUnderLoad(t *testing.T) {
	c := NewCache[int](CacheOptions{MaxWeight: 12, MaxBuilds: 2, MaxQueued: 8, Timeout: time.Minute})
	stop := make(chan struct{})
	checked := make(chan struct{})
	go func() {
		defer close(checked)
		for {
			select {
			case <-stop:
				return
			default:
				checkWeights(t, c)
			}
		}
	}()
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 400 {
				ctx, cancel := context.WithCancel(context.Background())
				if i%3 == 0 {
					go cancel()
				}
				key := strconv.Itoa((g*7 + i) % 24)
				_, _ = c.Get(ctx, "m"+strconv.Itoa(i%3), key, func(context.Context) (int, int64, error) {
					runtime.Gosched()
					return 1, int64(1 + i%3), nil
				})
				cancel()
			}
		})
	}
	wg.Wait()
	for c.pendingAll() != 0 {
		time.Sleep(time.Millisecond)
	}
	close(stop)
	<-checked
	checkWeights(t, c)
}

func (c *Cache[V]) pendingAll() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.scopes)
}

// A mirror within its share evicts the lists of the mirror furthest over its share, even in recent use; a mirror
// over its share evicts only its own idle lists.
func TestCacheFairShare(t *testing.T) {
	c, clk := testCache[int](10)
	ctx := context.Background()
	get := func(scope, k string) error {
		clk.add(time.Second) // a distinct time of use for each list
		_, err := c.Get(ctx, scope, k, value(1, 2))
		checkWeights(t, c)
		return err
	}
	for _, k := range []string{"a1", "a2", "a3", "a4", "a5"} {
		if err := get("a", k); err != nil {
			t.Fatal(err)
		}
	}
	if err := get("b", "b1"); err != nil {
		t.Fatalf("a mirror within its share is refused: %v", err)
	}
	if _, ok := c.Peek("a1"); ok {
		t.Error("the least recently used list of the mirror over its share is kept")
	}
	if err := get("a", "a6"); !errors.Is(err, ecosystem.ErrIndexFull) {
		t.Errorf("a mirror over its share evicts lists in use: %v", err)
	}
	clk.add(2 * time.Minute)
	if err := get("a", "a7"); err != nil {
		t.Fatalf("a mirror over its share with idle lists of its own: %v", err)
	}
	if _, ok := c.Peek("b1"); !ok {
		t.Error("a mirror over its share evicted the list of another mirror")
	}
	if _, ok := c.Peek("a2"); ok {
		t.Error("the idle list of the mirror over its share is kept")
	}
}

// A build that panics fails its callers with ErrBuildFailed, frees the turn of its scope, and keeps no weight.
func TestCacheBuildPanics(t *testing.T) {
	c, _ := testCache[int](10)
	for range 2 {
		_, err := c.Get(context.Background(), "m", "k", func(context.Context) (int, int64, error) {
			panic("upstream text")
		})
		if err != ErrBuildFailed || strings.Contains(err.Error(), "upstream text") {
			t.Fatalf("err = %v", err)
		}
	}
	checkWeights(t, c)
	if v, err := c.Get(context.Background(), "m", "k", value(5, 1)); err != nil || v != 5 {
		t.Errorf("after a panic: %d, %v", v, err)
	}
	if c.pendingOf("m") != 0 {
		t.Error("the scope keeps a build that panicked")
	}
}
