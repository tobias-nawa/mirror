// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeExport is an OSV export with one MAL record for demo 1.0.0 in the npm folder. It answers once release is
// closed.
type fakeExport struct {
	*httptest.Server
	release chan struct{}
}

func newFakeExport(t *testing.T) *fakeExport {
	t.Helper()
	modified := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	record := `{"id":"MAL-2026-1","modified":"` + modified + `","affected":[{"package":{"ecosystem":"npm",` +
		`"name":"demo"},"versions":["1.0.0"]}]}`
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("MAL-2026-1.json")
	if err == nil {
		_, err = w.Write([]byte(record))
	}
	if err == nil {
		err = zw.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"/npm/modified_id.csv": modified + ",MAL-2026-1\n", "/npm/all.zip": buf.String(),
		"/npm/MAL-2026-1.json": record}
	e := &fakeExport{release: make(chan struct{})}
	e.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-e.release:
		case <-r.Context().Done():
			return
		}
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(e.Close)
	return e
}

// doer sends every request to the fake export.
func (e *fakeExport) doer() doerFunc {
	c, host := e.Client(), strings.TrimPrefix(e.URL, "http://")
	return func(req *http.Request) (*http.Response, error) {
		req.URL.Scheme, req.URL.Host = "http", host
		return c.Do(req)
	}
}

func TestServeReadsTheFeed(t *testing.T) {
	t.Parallel()
	export := newFakeExport(t)
	up := newFakeRegistry(t)
	r := startServe(t, testConfig(t, t.TempDir(), ""), up, func(o *startOptions) {
		o.feed, o.feedClient, o.feedURL = nil, export.doer(), "https://osv.example"
	})
	token := r.pullToken()

	// Before the first load the node is not ready, and every version is blocked.
	r.want(r.url("repository", "/readyz"), "", http.StatusServiceUnavailable, "not ready")
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), token, http.StatusServiceUnavailable,
		"feed-unavailable")

	close(export.release)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if code, _ := r.get(r.url("repository", "/readyz"), ""); code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not ready 10 seconds after the export answered:\n%s", r.stderr)
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), token, http.StatusForbidden, "malware")
	if read, err := r.n.feed.LastRead(context.Background()); err != nil || read.IsZero() {
		t.Errorf("LastRead = %v, %v", read, err)
	}
	r.stop()
	if r.n.updater != nil {
		t.Error("the updater still runs after the stop")
	}
}

func TestStopFeedDeadline(t *testing.T) {
	t.Parallel()
	// An update that does not stop by the deadline fails the stop; the database still closes.
	n := openNode(t)
	n.updater = &feedRunner{cancel: func() {}, done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := n.shutdown(ctx); err == nil || !strings.Contains(err.Error(), "did not stop") || n.st != nil {
		t.Errorf("shutdown = %v, store %v", err, n.st)
	}
	n = openNode(t)
	n.paths.database = "\x00/mirror.db"
	if err := n.openCore(startOptions{}); err == nil || !strings.Contains(err.Error(), "temp folder") {
		t.Errorf("openCore with a bad temp folder: %v", err)
	}
}

// TestShutdownStopsTheFeedFirst: the stop cancels the updater before the ports drain, so an updater that ended by
// then is never reported as late, even when the deadline passed while the ports drained.
func TestShutdownStopsTheFeedFirst(t *testing.T) {
	t.Parallel()
	for range 50 {
		done := make(chan struct{})
		n := &node{updater: &feedRunner{cancel: func() { close(done) }, done: done}}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := n.shutdown(ctx); err != nil {
			t.Fatalf("shutdown = %v", err)
		}
	}
}
