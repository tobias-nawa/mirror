// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestReload(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	loadNPM(e)
	e.mustUpdate()
	ctx := context.Background()
	if read, _ := e.feed.LastRead(ctx); read.IsZero() {
		t.Fatal("npm was not read")
	}
	commit, err := e.feed.PrepareReload(ctx, Settings{Types: []string{"pypi", "npm", "oci"}, MaxAge: 48 * time.Hour,
		MaxChanged: 7})
	if err != nil {
		t.Fatal(err)
	}
	// Nothing is in force before the commit.
	if got := e.feed.tuned(); !slices.Equal(got.types, []string{"npm"}) || got.maxAge != 24*time.Hour {
		t.Errorf("before the commit: %+v", got)
	}
	commit()
	got := e.feed.tuned()
	if !slices.Equal(got.types, []string{"npm", "pypi"}) || got.maxAge != 48*time.Hour || got.maxChanged != 7 ||
		got.maxArchiveSize != DefaultMaxArchiveSize || got.client == nil {
		t.Errorf("after the commit: %+v", got)
	}
	// pypi has no data yet, so the node is not ready, and the next run starts at once.
	if read, _ := e.feed.LastRead(ctx); !read.IsZero() {
		t.Errorf("LastRead with an unread type = %v", read)
	}
	select {
	case <-e.feed.kick:
	default:
		t.Error("a new type did not start an update")
	}
	e.bucket.put("PyPI", "MAL-2025-9", t1, "PyPI", "evil", `"versions":["1.0"]`)
	e.mustUpdate()
	if a, _ := e.feed.Lookup(ctx, "pypi", "evil", "1.0"); a.Status != Reported {
		t.Errorf("after the update: %+v", a)
	}
}

func TestReloadFewerTypes(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm", "pypi")
	// Fewer types start no update.
	commit, err := e.feed.PrepareReload(context.Background(), Settings{Types: []string{"npm"}, MaxAge: time.Hour,
		Client: http.DefaultClient})
	if err != nil {
		t.Fatal(err)
	}
	commit()
	if got := e.feed.tuned(); got.client != http.DefaultClient || len(e.feed.kick) != 0 ||
		!slices.Equal(got.types, []string{"npm"}) {
		t.Errorf("after the commit: %+v, %d kicks", got, len(e.feed.kick))
	}
}

func TestReloadRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for name, c := range map[string]struct {
		ctx context.Context
		s   Settings
	}{
		"no maximum age":      {context.Background(), Settings{Types: []string{"npm"}}},
		"negative size":       {context.Background(), Settings{MaxAge: time.Hour, MaxArchiveSize: -1}},
		"negative changes":    {context.Background(), Settings{MaxAge: time.Hour, MaxChanged: -1}},
		"database unreadable": {ended, Settings{MaxAge: time.Hour, Types: []string{"cargo"}}},
	} {
		if commit, err := e.feed.PrepareReload(c.ctx, c.s); err == nil || commit != nil {
			t.Errorf("%s: PrepareReload = %v", name, err)
		}
	}
	if got := e.feed.tuned(); !slices.Equal(got.types, []string{"npm"}) || got.maxAge != 24*time.Hour {
		t.Errorf("a refused reload changed the feed: %+v", got)
	}
}

func TestRunAfterKick(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	loadNPM(e)
	e.feed.opts.Interval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e.feed.Run(ctx)
		close(done)
	}()
	for e.bucket.count("/npm/modified_id.csv") < 1 {
		time.Sleep(time.Millisecond)
	}
	e.feed.kick <- struct{}{}
	for e.bucket.count("/npm/modified_id.csv") < 2 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}
