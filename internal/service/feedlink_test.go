// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// noExport is an HTTP client that the tests of the link never use.
type noExport struct{}

func (noExport) Do(*http.Request) (*http.Response, error) {
	return nil, errors.New("no export in this test")
}

func TestFeedLink(t *testing.T) {
	st, _, _ := openStores(t)
	dir := t.TempDir()
	ctx := context.Background()
	read := testNow.Add(-time.Hour)
	if err := st.PutFeedSource(ctx, store.FeedSource{Ecosystem: "npm", ReadAt: read}); err != nil {
		t.Fatal(err)
	}
	err := st.PutFeedRecords(ctx, []store.FeedRecord{{Ecosystem: "npm", ID: "MAL-1", Modified: read,
		Entries: []store.FeedEntry{{Type: "npm", Name: "demo", Data: []byte(`{"versions":["1.0.0"]}`)},
			{Type: "npm", Name: "odd", Data: []byte(`{"failed":true,"unreadable":true}`)},
			{Type: "npm", Name: "bad", Data: []byte(`x`)}}}})
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.New(ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	f, err := feed.New(ctx, feed.Options{Store: st, Client: noExport{}, Types: []string{"npm"}, MaxAge: 24 * time.Hour,
		Audit: FeedAudit(log, func() time.Time { return testNow }), TempDir: dir,
		Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	link := FeedOf(f)
	cases := []struct {
		typ, pkg, version string
		want              policy.FeedStatus
	}{
		{"npm", "demo", "1.0.0", policy.FeedListed},
		{"npm", "odd", "2.0.0", policy.FeedListed},
		{"npm", "demo", "1.0.1", policy.FeedNotListed},
		{"pypi", "demo", "1.0", policy.FeedUnknown},
	}
	for _, c := range cases {
		got, err := link.Lookup(ctx, c.typ, c.pkg, c.version)
		if err != nil || got.Status != c.want {
			t.Errorf("Lookup(%s %s %s) = %+v, %v; want status %d", c.typ, c.pkg, c.version, got, err, c.want)
		}
	}
	if _, err := link.Lookup(ctx, "npm", "bad", "1.0.0"); err == nil {
		t.Error("Lookup of a broken entry gave no error")
	}
	state, ok := link.(interface {
		LastRead(context.Context) (time.Time, error)
	})
	if got, err := state.LastRead(ctx); !ok || err != nil || !got.Equal(read) {
		t.Errorf("LastRead = %v, %v", got, err)
	}
}

func TestFeedAudit(t *testing.T) {
	st, _, _ := openStores(t)
	ctx := context.Background()
	log, err := audit.New(ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	a := FeedAudit(log, func() time.Time { return testNow })
	m := store.QuarantineMark{SHA256: [32]byte{1}, Type: "npm", Package: "chalk", Version: "5.6.1",
		Report: "MAL-2025-46969", MarkedAt: testNow}
	err = st.WriteAgreed(ctx, func(ag *store.Agreed) error {
		if _, err := ag.PutQuarantineMark(ctx, m); err != nil {
			return err
		}
		return a.Marked(ctx, ag, m)
	})
	if err != nil {
		t.Fatal(err)
	}
	ok := feed.Result{Type: "npm", Ecosystem: "npm", Start: testNow, Archive: true, Stored: 3,
		Unreadable: []string{"MAL-1"}, Skipped: 1, Removed: []string{"MAL-7"}}
	failed := feed.Result{Type: "pypi", Ecosystem: "PyPI", Start: testNow,
		Err: errors.New("feed: the list of PyPI:\x1b[31m status 500 \u00e9")}
	for _, r := range []feed.Result{ok, failed} {
		if err := st.WriteAgreed(ctx, func(ag *store.Agreed) error { return a.Updated(ctx, ag, r) }); err != nil {
			t.Fatal(err)
		}
	}
	list, err := st.AuditEntries(ctx, store.AuditFilter{}, store.AuditPage{Oldest: true, Limit: 10})
	if err != nil || len(list) != 3 {
		t.Fatalf("audit log = %+v, %v", list, err)
	}
	want := []string{"malware.mark malware", "feed.update ", "feed.update feed-unavailable"}
	for i, e := range list {
		if got := e.Kind + " " + e.Code; got != want[i] {
			t.Errorf("entry %d = %q, want %q", i, got, want[i])
		}
	}
	if d := string(list[1].Details); !strings.Contains(d, `"unreadable_records"`) || !strings.Contains(d, "MAL-1") ||
		!strings.Contains(d, `"skipped"`) || !strings.Contains(d, "MAL-7") {
		t.Errorf("details of the update = %s", d)
	}
	if d := string(list[2].Details); !strings.Contains(d, "PyPI:?[31m status 500 ?") {
		t.Errorf("details of the failed update = %s", d)
	}
}
