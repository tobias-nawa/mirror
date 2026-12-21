// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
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

func TestCacheBuildsOnce(t *testing.T) {
	c := NewCache[string](10)
	var builds int
	var mu sync.Mutex
	release := make(chan struct{})
	build := func() (string, int64, error) {
		mu.Lock()
		builds++
		mu.Unlock()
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
	if builds != 1 || !slices.Equal(got, []string{"v", "v", "v", "v"}) {
		t.Errorf("builds = %d, values %q", builds, got)
	}
	if v, ok := c.Peek("k"); !ok || v != "v" {
		t.Errorf("Peek = %q, %v", v, ok)
	}
	if _, ok := c.Peek("other"); ok {
		t.Error("Peek found a key that was never built")
	}
}

func TestCacheKeepsNoError(t *testing.T) {
	c := NewCache[int](10)
	boom := errors.New("boom")
	if _, err := c.Get(context.Background(), "k", func() (int, int64, error) { return 0, 0, boom }); err != boom {
		t.Fatalf("err = %v", err)
	}
	if _, ok := c.Peek("k"); ok {
		t.Error("a failed build is kept")
	}
	v, err := c.Get(context.Background(), "k", func() (int, int64, error) { return 7, 1, nil })
	if err != nil || v != 7 {
		t.Errorf("second build = %d, %v", v, err)
	}
}

func TestCacheEvicts(t *testing.T) {
	c := NewCache[int](3)
	get := func(k string, w int64) {
		t.Helper()
		if _, err := c.Get(context.Background(), k, func() (int, int64, error) { return 1, w, nil }); err != nil {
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

func TestCacheWaiterLeaves(t *testing.T) {
	c := NewCache[int](10)
	release := make(chan struct{})
	started := make(chan struct{})
	go func() {
		_, _ = c.Get(context.Background(), "k", func() (int, int64, error) {
			close(started)
			<-release
			return 1, 1, nil
		})
	}()
	<-started
	if _, ok := c.Peek("k"); ok {
		t.Error("Peek returned a value that is still being built")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Get(ctx, "k", nil); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want the error of ctx", err)
	}
	// A value in the making is never evicted.
	c.mu.Lock()
	c.weight = 100
	c.evict("none")
	c.mu.Unlock()
	close(release)
}

func TestAbsent(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	a := NewAbsent(time.Minute, 2)
	a.Add("x/", now)
	if !a.Has("x/", now.Add(59*time.Second)) || a.Has("y/", now) {
		t.Error("Has does not see an added key, or sees one never added")
	}
	if a.Has("x/", now.Add(time.Minute)) || a.Has("x/", now) {
		t.Error("an expired key is still there")
	}
	a.Add("a/", now)
	a.Add("b/", now)
	a.Add("c/", now)
	if a.Has("a/", now) || !a.Has("c/", now) {
		t.Error("a full set is not cleared before a new key")
	}
}
