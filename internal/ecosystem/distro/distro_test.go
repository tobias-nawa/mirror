// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEncodingOf(t *testing.T) {
	tests := map[string]struct {
		enc   string
		known bool
	}{
		"primary.xml.gz": {Gzip, true}, "primary.xml.zst": {Zstd, true}, "primary.xml.xz": {XZ, true},
		"primary.xml.bz2": {Bzip2, true}, "primary.xml": {Plain, true}, "primary": {Plain, true},
		"primary.xml.zck": {"", false}, "primary.xml.lz4": {"", false}, "a.lzma": {"", false}, "a.Z": {"", false},
	}
	for name, want := range tests {
		if enc, known := EncodingOf(name); enc != want.enc || known != want.known {
			t.Errorf("EncodingOf(%q) = %q, %v, want %q, %v", name, enc, known, want.enc, want.known)
		}
	}
}

func TestCheckPath(t *testing.T) {
	good := []string{"a", "repodata/repomd.xml", "fedora/44/Packages/d/demo-1.0-1.fc44.noarch.rpm",
		"libstdc++-1:2.rpm", "a%20b", strings.Repeat("a/", MaxPathSegments-1) + "a", strings.Repeat("a", MaxPathLen)}
	for _, p := range good {
		if err := CheckPath(p); err != nil {
			t.Errorf("CheckPath(%q) = %v", p, err)
		}
	}
	bad := []string{"", "/a", "a/", "a//b", "./a", "a/./b", "a/../b", "..", "a b", "a\\b", "a?b", "a#b", "a\tb",
		"caf\u00e9", "a\x7f", strings.Repeat("a/", MaxPathSegments) + "a", strings.Repeat("a", MaxPathLen+1)}
	for _, p := range bad {
		if err := CheckPath(p); err == nil {
			t.Errorf("CheckPath(%q) passed", p)
		}
	}
}

func TestSource(t *testing.T) {
	tests := map[string]string{
		"repodata/repomd.xml":    "./repodata/repomd.xml",
		"a:b/c%d.rpm":            "./a:b/c%25d.rpm",
		"Packages/libstdc++.rpm": "./Packages/libstdc++.rpm",
	}
	for in, want := range tests {
		if got := Source(in); got != want {
			t.Errorf("Source(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDirs(t *testing.T) {
	tests := []struct {
		path string
		max  int
		want []string
	}{
		{"a/b/c/f.rpm", 10, []string{"a/b/c/", "a/b/", "a/", ""}},
		{"a/b/c/f.rpm", 2, []string{"a/b/c/", "a/b/"}},
		{"f.rpm", 3, []string{""}},
		{"a/f.rpm", 0, nil},
	}
	for _, tt := range tests {
		if got := Dirs(tt.path, tt.max); !slices.Equal(got, tt.want) {
			t.Errorf("Dirs(%q, %d) = %q, want %q", tt.path, tt.max, got, tt.want)
		}
	}
}

func testCache[V any](weight int64) *Cache[V] {
	return NewCache[V](CacheOptions{MaxWeight: weight, MaxBuilds: 2, MaxQueued: 1, Timeout: time.Minute})
}

func TestCacheBuildsOnce(t *testing.T) {
	c := testCache[string](10)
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
			v, err := c.Get(context.Background(), "k", build)
			if err != nil {
				t.Error(err)
			}
			got[i] = v
		})
	}
	time.Sleep(50 * time.Millisecond)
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
	c := testCache[int](10)
	boom := errors.New("boom")
	if _, err := c.Get(context.Background(), "k", func(context.Context) (int, int64, error) {
		return 0, 0, boom
	}); err != boom {
		t.Fatalf("err = %v", err)
	}
	if _, ok := c.Peek("k"); ok {
		t.Error("a failed build is kept")
	}
	v, err := c.Get(context.Background(), "k", func(context.Context) (int, int64, error) { return 7, 1, nil })
	if err != nil || v != 7 {
		t.Errorf("second build = %d, %v", v, err)
	}
}

func TestCacheEvicts(t *testing.T) {
	c := testCache[int](3)
	get := func(k string, w int64) {
		t.Helper()
		if _, err := c.Get(context.Background(), k, func(context.Context) (int, int64, error) {
			return 1, w, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	get("a", 1)
	get("b", 1)
	get("a", 1) // a is now used after b
	get("c", 2) // over the bound: b goes
	if _, ok := c.Peek("b"); ok {
		t.Error("the least recently used value is kept")
	}
	if _, ok := c.Peek("a"); !ok {
		t.Error("a recently used value was evicted")
	}
	get("big", 10) // heavier than the bound: it alone stays
	for _, k := range []string{"a", "c"} {
		if _, ok := c.Peek(k); ok {
			t.Errorf("%s is kept next to a value heavier than the bound", k)
		}
	}
	if _, ok := c.Peek("big"); !ok {
		t.Error("the heavy value is not kept")
	}
}

// A caller that leaves does not end the build: the callers that wait get its value.
func TestCacheCallerLeaves(t *testing.T) {
	c := testCache[int](10)
	release := make(chan struct{})
	started := make(chan struct{})
	var buildCtx context.Context
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error)
	go func() {
		_, err := c.Get(ctx, "k", func(bctx context.Context) (int, int64, error) {
			buildCtx = bctx
			close(started)
			<-release
			return 1, 1, bctx.Err()
		})
		first <- err
	}()
	<-started
	if _, ok := c.Peek("k"); ok {
		t.Error("Peek returned a value that is still being built")
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Errorf("the caller that left got %v", err)
	}
	if _, ok := buildCtx.Deadline(); !ok {
		t.Error("the build has no deadline")
	}
	// A value in the making is never evicted.
	c.mu.Lock()
	c.weight = 100
	c.evict("none")
	c.mu.Unlock()
	close(release)
	v, err := c.Get(context.Background(), "k", nil)
	if err != nil || v != 1 {
		t.Errorf("a waiting caller got %d, %v", v, err)
	}
}

// The builds run at most MaxBuilds at once, at most MaxQueued wait, and any more fail with ErrBusy.
func TestCacheBoundsBuilds(t *testing.T) {
	c := testCache[int](100)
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
	for _, k := range []string{"a", "b", "c"} {
		wg.Go(func() {
			if _, err := c.Get(context.Background(), k, slow); err != nil {
				t.Errorf("%s: %v", k, err)
			}
		})
	}
	for c.queuedNow() != 1 {
		time.Sleep(time.Millisecond)
	}
	if _, err := c.Get(context.Background(), "d", slow); err != ErrBusy {
		t.Errorf("a build beyond the queue: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	c.opts.MaxQueued = 2
	if _, err := c.Get(ctx, "e", slow); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a queued build whose deadline passed: %v", err)
	}
	close(release)
	wg.Wait()
	if most.Load() != 2 {
		t.Errorf("%d builds ran at once, want 2", most.Load())
	}
}

func (c *Cache[V]) queuedNow() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.queued
}

func TestAbsent(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	a := NewAbsent(time.Minute, 2)
	a.Miss("x/", now)
	if a.Has("x/", now) {
		t.Error("one miss counts as absent")
	}
	a.Miss("x/", now.Add(time.Second))
	if !a.Has("x/", now.Add(59*time.Second)) || a.Has("y/", now) {
		t.Error("Has does not see two misses, or sees a key never missed")
	}
	if a.Has("x/", now.Add(time.Minute+time.Second)) {
		t.Error("an expired key is still there")
	}
	// A miss after the lifetime starts over.
	a.Miss("x/", now)
	a.Miss("x/", now.Add(2*time.Minute))
	if a.Has("x/", now.Add(2*time.Minute)) {
		t.Error("two misses further apart than the lifetime count as absent")
	}
	// A key that was present never counts as absent.
	a.Present("r/")
	a.Miss("r/", now)
	a.Miss("r/", now)
	if a.Has("r/", now) {
		t.Error("a present key counts as absent")
	}
	// Full maps are cleared before a new key.
	a.Miss("a/", now)
	a.Miss("b/", now)
	if _, ok := a.misses["x/"]; ok || len(a.misses) != 1 {
		t.Errorf("a full map is not cleared before a new key: %v", a.misses)
	}
	a.Present("s/")
	a.Present("t/")
	if len(a.present) != 1 {
		t.Errorf("present holds %d keys after a new key in a full map", len(a.present))
	}
}
