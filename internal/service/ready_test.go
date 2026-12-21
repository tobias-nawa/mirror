// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// stateFeed is a feed that says when it was read.
type stateFeed struct {
	fakeFeed
	read time.Time
	err  error
}

func (f *stateFeed) LastRead(context.Context) (time.Time, error) { return f.read, f.err }

func TestReady(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "demo-1.0.tar.gz", content: "one"}}})
	if err := e.blobs.Close(); err != nil {
		t.Fatal(err)
	}
	status, body := e.get("file/demo@1.0/demo-1.0.tar.gz", goodToken)
	wantStatus(t, status, body, http.StatusForbidden, codeStorageFull)
}
