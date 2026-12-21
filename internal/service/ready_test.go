// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/service/cache"
	"github.com/tobias-nawa/mirror/internal/store"
)

// stateFeed is a feed that says when it was read.
type stateFeed struct {
	fakeFeed
	read time.Time
	err  error
}

func (f *stateFeed) LastRead(context.Context) (time.Time, error) { return f.read, f.err }

func TestReady(t *testing.T) {
	tests := []struct {
		name string
		feed Feed
		want bool
	}{
		{"no feed", noFeed{}, false},
		{"feed without its read time", &fakeFeed{}, false},
		{"fresh feed", &stateFeed{read: testNow.Add(-time.Hour)}, true},
		{"feed at its maximum age", &stateFeed{read: testNow.Add(-24 * time.Hour)}, true},
		{"old feed", &stateFeed{read: testNow.Add(-25 * time.Hour)}, false},
		{"feed read in the future", &stateFeed{read: testNow.Add(time.Minute)}, false},
		{"feed never read", &stateFeed{}, false},
		{"feed state unreadable", &stateFeed{read: testNow, err: errors.New("table missing")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, "npm", nil)
			e.core.feed = tt.feed
			if got := e.core.Ready(); got != tt.want {
				t.Errorf("Ready = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestReadyAfterClose(t *testing.T) {
	e := newEnv(t, "npm", nil)
	e.core.feed = &stateFeed{read: testNow}
	if !e.core.Ready() {
		t.Fatal("a fresh core is not ready")
	}
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	if e.core.Ready() {
		t.Error("ready with a closed database")
	}
	e = newEnv(t, "npm", nil)
	e.core.feed = &stateFeed{read: testNow}
	if err := e.core.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.core.Ready() {
		t.Error("ready after Close")
	}
}

// TestFlightsClose: close waits for a running download, and a new download is refused from then on.
func TestFlightsClose(t *testing.T) {
	fs := newFlights(Limits{FileTimeout: time.Minute, DownloadGrace: time.Hour, MaxDownloads: 4})
	release, started := make(chan struct{}), make(chan struct{})
	result := make(chan outcome, 1)
	go func() {
		result <- fs.do(context.Background(), "a", func(context.Context) outcome {
			close(started)
			<-release
			return fail("done", "")
		})
	}()
	<-started
	closed := make(chan error, 1)
	go func() { closed <- fs.close(context.Background()) }()
	for isClosed := false; !isClosed; {
		fs.mu.Lock()
		isClosed = fs.closed
		fs.mu.Unlock()
	}
	if out := fs.do(context.Background(), "b", func(context.Context) outcome { return outcome{} }); out.fail == nil ||
		out.fail.code != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("a new download after close: %+v", out.fail)
	}
	select {
	case err := <-closed:
		t.Fatalf("close returned %v while a download runs", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if err := <-closed; err != nil {
		t.Errorf("close = %v", err)
	}
	if out := <-result; out.fail.code != "done" {
		t.Errorf("the running download got %+v", out.fail)
	}
}

// TestFlightsCloseDeadline: at the deadline close cancels the running downloads and waits until they ended.
func TestFlightsCloseDeadline(t *testing.T) {
	fs := newFlights(Limits{FileTimeout: time.Hour, DownloadGrace: time.Hour, MaxDownloads: 4})
	started, ended := make(chan struct{}), make(chan struct{})
	go fs.do(context.Background(), "a", func(fctx context.Context) outcome {
		close(started)
		<-fctx.Done()
		close(ended)
		return outcome{}
	})
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := fs.close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("close = %v, want the deadline", err)
	}
	select {
	case <-ended:
	default:
		t.Error("close returned before the canceled download ended")
	}
}

// TestNoDownloadAfterClose: a closed core starts no download, and the client is told to retry. The fake adapter
// answers every refusal with 403.
func TestNoDownloadAfterClose(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "demo-1.0.tar.gz", content: "one"}}})
	if err := e.core.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	status, body := e.get("file/demo@1.0/demo-1.0.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, ecosystem.CodeUpstreamUnavailable)
	if e.up.count("/files/demo/demo-1.0.tar.gz") != 0 {
		t.Error("a closed core fetched a file")
	}
}

// TestDownloadWithoutStorage: a temp file that cannot be created ends the download with storage-full.
func TestDownloadWithoutStorage(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "demo-1.0.tar.gz", content: "one"}}})
	if err := e.blobs.Close(); err != nil {
		t.Fatal(err)
	}
	status, body := e.get("file/demo@1.0/demo-1.0.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeStorageFull)
}

// TestFullCacheServesWithoutStoring: a file over the cache limits is verified, gets its hash record, and is served
// from its temp file without being stored, with storage-full; the next file that fits is stored and clears the
// alert. A mirror in off stores nothing and raises nothing.
func TestFullCacheServesWithoutStoring(t *testing.T) {
	e := newEnv(t, "pypi", func(s *config.Settings) {
		limit := config.Size(4)
		s.Cache.MaxSize = &limit
	})
	al := withAlerts(t, e)
	s := e.core.state.Load().settings
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "too large"}}})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if body != "too large" {
		t.Errorf("body %q", body)
	}
	wantStored(t, e, "too large", false)
	full := activeOf(t, al)[codeStorageFull]
	if len(full) != 1 || full[0].Subject.Setting != "cache.max_size" || full[0].Subject.Limit != "4" {
		t.Fatalf("storage-full alerts %+v", full)
	}
	if _, err := e.st.HashRecord(context.Background(), store.HashKey{Type: "pypi", Package: "demo", Version: "1.0",
		File: "file/demo@1.0/a.tar.gz"}); err != nil {
		t.Errorf("hash record of a file served without being stored: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(e.blobDir, "tmp")); err != nil || len(entries) != 0 {
		t.Errorf("temp files %v, %v", entries, err)
	}
	limit := config.Size(1 << 20)
	s.Cache.MaxSize = &limit
	e.publish("demo", ver{v: "1.1", published: old, files: []upFile{{name: "b.tar.gz", content: "fits"}}})
	status, body = e.get("file/demo@1.1/b.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	wantStored(t, e, "fits", true)
	if full := activeOf(t, al)[codeStorageFull]; len(full) != 1 {
		t.Errorf("storage-full within fullHold of the failed store: %+v", full)
	}
	e.core.full.mu.Lock()
	e.core.full.failed = e.core.now().Add(-fullHold)
	e.core.full.mu.Unlock()
	e.publish("demo", ver{v: "1.3", published: old, files: []upFile{{name: "d.tar.gz", content: "later"}}})
	status, body = e.get("file/demo@1.3/d.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	if full := activeOf(t, al)[codeStorageFull]; len(full) != 0 {
		t.Errorf("storage-full after a store past fullHold: %+v", full)
	}
	s.Mirrors["main"].Cache.Mode = "off"
	e.publish("demo", ver{v: "1.2", published: old, files: []upFile{{name: "c.tar.gz", content: "off"}}})
	status, body = e.get("file/demo@1.2/c.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusOK, "")
	wantStored(t, e, "off", false)
	if full := activeOf(t, al)[codeStorageFull]; len(full) != 0 {
		t.Errorf("storage-full in off: %+v", full)
	}
}

// wantStored checks whether the blob of content is stored on the node of e.
func wantStored(t *testing.T, e *env, content string, want bool) {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	d, err := blob.DigestFromBytes(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	f, err := e.blobs.Open(context.Background(), d)
	if err == nil {
		_ = f.Close()
	}
	if got := err == nil; got != want {
		t.Errorf("blob of %q stored: %v, want %v", content, got, want)
	}
}

// TestStorageFullOnce: a failed store within raiseEvery of the last raise raises nothing, and a store clears the
// alert only fullHold after the last failed store.
func TestStorageFullOnce(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	al := withAlerts(t, e)
	at := time.Now()
	e.core.now = func() time.Time { return at }
	ctx := context.Background()
	e.core.storageFull(ctx, alerts.Subject{Setting: "cache.max_size", Limit: "4", Value: "9"})
	e.core.storageFull(ctx, alerts.Subject{Setting: "storage.dir"})
	if full := activeOf(t, al)[codeStorageFull]; len(full) != 1 || full[0].Subject.Setting != "cache.max_size" {
		t.Fatalf("storage-full within raiseEvery: %+v", full)
	}
	at = at.Add(raiseEvery)
	e.core.storageFull(ctx, alerts.Subject{Setting: "storage.dir"})
	if full := activeOf(t, al)[codeStorageFull]; len(full) != 2 {
		t.Fatalf("storage-full after raiseEvery: %+v", full)
	}
	at = at.Add(fullHold - time.Second)
	e.core.storedAgain(ctx)
	if full := activeOf(t, al)[codeStorageFull]; len(full) != 2 {
		t.Errorf("storage-full within fullHold: %+v", full)
	}
	at = at.Add(time.Second)
	e.core.storedAgain(ctx)
	if full := activeOf(t, al)[codeStorageFull]; len(full) != 0 {
		t.Errorf("storage-full after fullHold: %+v", full)
	}
}

// TestKeepHoldsTheBlob: a stored blob cannot be removed until the outcome releases it, so a cleanup run between
// Commit and the open of each waiting request does not fail them; a store that fails ends in storage-full.
func TestKeepHoldsTheBlob(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	r := &request{c: e.core, m: e.core.state.Load().mirrors["main"], a: e.adapter, now: time.Now()}
	ctx := context.Background()
	tmp, err := e.blobs.CreateTemp()
	if err != nil {
		t.Fatal(err)
	}
	d, n, err := tmp.Fill(strings.NewReader("held"), 64)
	if err != nil {
		t.Fatal(err)
	}
	out, stored := r.keep(ctx, tmp, d, n)
	if out.fail != nil || !stored {
		t.Fatalf("keep: %+v, %v", out.fail, stored)
	}
	if err := e.blobs.Remove(d); !errors.Is(err, blob.ErrInUse) {
		t.Errorf("Remove of a held blob: %v", err)
	}
	f, err := out.open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out.release()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.blobs.Remove(d); err != nil {
		t.Errorf("Remove after the release: %v", err)
	}
	if tmp, err = e.blobs.CreateTemp(); err != nil {
		t.Fatal(err)
	}
	if d, n, err = tmp.Fill(strings.NewReader("lost"), 64); err != nil {
		t.Fatal(err)
	}
	if err := e.blobs.Close(); err != nil {
		t.Fatal(err)
	}
	if out, stored := r.keep(ctx, tmp, d, n); out.fail == nil || out.fail.code != codeStorageFull || stored {
		t.Errorf("keep on a closed store: %+v, %v", out.fail, stored)
	}
}

// panicWriter is a record of uses that panics, as a bug would.
type panicWriter struct{}

func (panicWriter) RecordStoredBlob(context.Context, store.BlobServe) error {
	panic("record a stored blob")
}

func (panicWriter) RecordBlobServes(context.Context, []store.BlobServe) error { return nil }

// TestDownloadPanicReleases: a panic after the store releases the hold of the blob, so eviction can remove it.
func TestDownloadPanicReleases(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.core.uses = cache.New(panicWriter{}, time.Now)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "a.tar.gz", content: "panics"}}})
	status, body := e.get("file/demo@1.0/a.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, ecosystem.CodeUpstreamUnavailable)
	sum := sha256.Sum256([]byte("panics"))
	d, err := blob.DigestFromBytes(sum[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := e.blobs.Remove(d); err != nil {
		t.Errorf("Remove after a panic: %v", err)
	}
}
