// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

func TestNewRefuses(t *testing.T) {
	e := newEnv(t, "npm")
	cases := []struct {
		name   string
		change func(*Options)
	}{
		{"no store", func(o *Options) { o.Store = nil }},
		{"no client", func(o *Options) { o.Client = nil }},
		{"no audit function", func(o *Options) { o.Marked = nil }},
		{"no maximum age", func(o *Options) { o.MaxAge = 0 }},
		{"negative interval", func(o *Options) { o.Interval = -time.Second }},
		{"negative time limit", func(o *Options) { o.UpdateTimeout = -time.Second }},
		{"negative workers", func(o *Options) { o.Workers = -1 }},
	}
	for _, c := range cases {
		o := e.options("npm")
		c.change(&o)
		if _, err := New(context.Background(), o); err == nil || !strings.HasPrefix(err.Error(), "feed: ") {
			t.Errorf("%s: New = %v, want an error", c.name, err)
		}
	}
}

func TestNewDefaults(t *testing.T) {
	st := newStore(t)
	f, err := New(context.Background(), Options{Store: st, Client: http.DefaultClient, MaxAge: time.Hour,
		Marked: func(context.Context, *store.Agreed, store.QuarantineMark) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	o := f.opts
	if o.BaseURL != DefaultBaseURL || o.Interval != DefaultInterval || o.UpdateTimeout != DefaultUpdateTimeout ||
		o.Workers != DefaultWorkers || o.Now == nil || o.Logger == nil {
		t.Errorf("defaults not applied: %+v", o)
	}
	// Without a type that has an OSV ecosystem, nothing is read and nothing is missing.
	if read, err := f.LastRead(context.Background()); err != nil || read.IsZero() {
		t.Errorf("LastRead without types = %v, %v; want the current time", read, err)
	}
	if err := f.Update(context.Background()); err != nil {
		t.Errorf("Update without types: %v", err)
	}
}

func TestNewReadError(t *testing.T) {
	e := newEnv(t, "npm")
	o := e.options("npm")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New(ctx, o); err == nil {
		t.Error("New read the database with an ended context")
	}
}

func TestNewClient(t *testing.T) {
	c, err := NewClient()
	if err != nil || c == nil {
		t.Fatalf("NewClient = %v, %v", c, err)
	}
	c.CloseIdleConnections()
}

func TestRun(t *testing.T) {
	e := newEnv(t, "npm")
	loadNPM(e)
	o := e.options("npm")
	o.Interval = time.Millisecond
	o.Logger = slog.New(slog.DiscardHandler)
	f, err := New(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		f.Run(ctx)
		close(done)
	}()
	for e.bucket.count("/npm/modified_id.csv") < 3 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if a, _ := f.Lookup(context.Background(), "npm", "chalk", "5.6.1"); a.Status != Reported {
		t.Errorf("after Run: %+v", a)
	}
}

func TestUpdateStops(t *testing.T) {
	e := newEnv(t, "npm")
	loadNPM(e)
	e.feed.opts.Logger = slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.feed.Update(ctx); err == nil {
		t.Error("Update ran with an ended context")
	}
	// The time limit ends a fetch of records; what was fetched is kept.
	e.feed.opts.UpdateTimeout = time.Nanosecond
	if err := e.update(); err == nil {
		t.Error("Update ran past its time limit")
	}
}

func TestBadBaseURL(t *testing.T) {
	e := newEnv(t, "npm")
	e.feed.opts.BaseURL = "http://a b"
	e.feed.opts.Logger = slog.New(slog.DiscardHandler)
	if err := e.update(); err == nil || !strings.Contains(err.Error(), "the list of npm") {
		t.Errorf("Update with a broken base URL: %v", err)
	}
}

// TestBrokenStoredEntry covers data in the database that does not decode: Lookup and the check of the cache refuse
// it, and the version stays blocked.
func TestBrokenStoredEntry(t *testing.T) {
	e := newEnv(t, "npm")
	e.cache("npm", "chalk", "5.6.1", 1)
	err := e.st.PutFeedRecords(context.Background(), []store.FeedRecord{{Ecosystem: "npm", ID: "MAL-1", Modified: t1,
		Entries: []store.FeedEntry{{Type: "npm", Name: "chalk", Data: []byte("x")}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.feed.Lookup(context.Background(), "npm", "chalk", "5.6.1"); err == nil {
		t.Error("Lookup decoded a broken entry")
	}
	e.bucket.put("npm", "MAL-1", t1, "npm", "chalk", `"versions":["5.6.1"]`)
	e.bucket.answer("/npm/MAL-1.json", http.StatusNotFound, "")
	if err := e.update(); err == nil || !strings.Contains(err.Error(), "does not decode") {
		t.Errorf("Update = %v, want the decode error of the check of the cache", err)
	}
}

func TestLookupReadError(t *testing.T) {
	e := newEnv(t, "npm")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.feed.Lookup(ctx, "npm", "chalk", "5.6.1"); err == nil {
		t.Error("Lookup read the database with an ended context")
	}
}

func TestStoreErrorsDuringUpdate(t *testing.T) {
	e := newEnv(t, "npm")
	loadNPM(e)
	e.feed.opts.Logger = slog.New(slog.DiscardHandler)
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.update(); err == nil || !strings.HasPrefix(err.Error(), "feed: ") {
		t.Errorf("Update on a closed database: %v", err)
	}
}

func TestStoredEntryRoundTrip(t *testing.T) {
	in := Entry{ID: "MAL-1", Type: "npm", Versions: []string{"1.0.0"},
		Ranges: []Range{{Type: RangeSemver, Events: []Event{{Kind: Introduced, Version: "0"}}}}}
	out, err := decodeEntry("npm", store.FeedMatch{ID: "MAL-1", Data: encodeEntry(in)})
	if err != nil || out.ID != in.ID || len(out.Versions) != 1 || len(out.Ranges) != 1 || out.Err != nil {
		t.Fatalf("round trip = %+v, %v", out, err)
	}
	in.Err = errors.New("bad")
	out, _ = decodeEntry("npm", store.FeedMatch{ID: "MAL-1", Data: encodeEntry(in)})
	if out.Err == nil || out.Check("1.0.0") != NotEvaluated {
		t.Errorf("a failed element came back as %+v", out)
	}
}

func TestNameKey(t *testing.T) {
	cases := []struct{ typ, in, want string }{
		{"pypi", "Some_.Package", "some-package"},
		{"pypi", "*", "*"},
		{"cargo", "Foo_Bar", "foo-bar"},
		{"nuget", "Foo.Bar", "foo.bar"},
		{"npm", "JSONStream", "JSONStream"},
		{"go", "example.com/M", "example.com/M"},
		{"maven", "org.X:y", "org.X:y"},
	}
	for _, c := range cases {
		if got := nameKey(c.typ, c.in); got != c.want {
			t.Errorf("nameKey(%s, %q) = %q, want %q", c.typ, c.in, got, c.want)
		}
	}
}

// TestDatabaseFailsDuringUpdate closes the database while the export answers: after the list, the read of the stored
// records fails; after a record, the write of the fetched records fails. Neither moves the read time.
func TestDatabaseFailsDuringUpdate(t *testing.T) {
	for _, path := range []string{"/npm/modified_id.csv", "/npm/MAL-2025-1.json"} {
		t.Run(path, func(t *testing.T) {
			e := newEnv(t, "npm")
			loadNPM(e)
			st := newStoreFile(t)
			e.feed.opts.Store = st
			var once sync.Once
			e.bucket.onServe = func(p string) {
				if p == path {
					once.Do(func() { _ = st.Close() })
				}
			}
			if err := e.update(); err == nil || !strings.HasPrefix(err.Error(), "feed: ") {
				t.Errorf("Update on a database closed at %s: %v", path, err)
			}
			if read, _ := e.feed.LastRead(context.Background()); !read.IsZero() {
				t.Errorf("LastRead = %v", read)
			}
		})
	}
}
