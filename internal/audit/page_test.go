// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"testing"

	"github.com/tobias-nawa/mirror/internal/store"
)

// appendEntries writes the events of each, one per i in [0, n), in one transaction.
func appendEntries(t *testing.T, l *Log, n int, each func(i int) Event) {
	t.Helper()
	ctx := context.Background()
	err := l.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		for i := range n {
			if _, err := l.Append(ctx, w, each(i)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestQueryFullPage reads pages of store.MaxAuditPage entries, the largest a query allows, in both directions: each
// page is whole, and More says whether entries follow it.
func TestQueryFullPage(t *testing.T) {
	l := newLog(t)
	const full = store.MaxAuditPage
	total := full + 2
	appendEntries(t, l, total, serve)
	for _, c := range []struct {
		name         string
		cursor       Cursor
		newest, last int64
		more         bool
	}{
		{"newest page", Cursor{}, int64(total), 3, true},
		{"older page, exactly full", Cursor{Before: int64(total) - 1}, int64(total) - 2, 1, false},
		{"older page, not full", Cursor{Before: 3}, 2, 1, false},
		{"newer page", Cursor{After: 1}, int64(full) + 1, 2, true},
		{"newer page, exactly full", Cursor{After: 2}, int64(total), 3, false},
	} {
		checkPage(t, l, c.name, Filter{}, c.cursor, c.newest, c.last, c.more)
	}
}

// TestQueryFullPageFiltered reads a full page of matching entries with only entries that do not match before and
// after it: no matching entry follows in either direction, so More is false.
func TestQueryFullPageFiltered(t *testing.T) {
	l := newLog(t)
	const full = store.MaxAuditPage
	other := func(i int) Event {
		e := serve(i)
		e.Mirror = "npm-other"
		return e
	}
	appendEntries(t, l, full+2, func(i int) Event {
		if i == 0 || i == full+1 {
			return other(i)
		}
		return serve(i)
	})
	f := Filter{Mirror: "npm-main"}
	checkPage(t, l, "newest page", f, Cursor{}, int64(full)+1, 2, false)
	checkPage(t, l, "newer page", f, Cursor{After: 1}, int64(full)+1, 2, false)
}

// checkPage queries a full page and checks that it holds the ids newest down to last without a gap, and More.
func checkPage(t *testing.T, l *Log, name string, f Filter, c Cursor, newest, last int64, more bool) {
	t.Helper()
	p, err := l.Query(context.Background(), f, c, store.MaxAuditPage)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	got := ids(p)
	if len(got) == 0 || got[0] != newest || got[len(got)-1] != last || int64(len(got)) != newest-last+1 ||
		p.More != more {
		t.Errorf("%s: entries %v..., more %v; want %d to %d, more %v", name, got[:min(len(got), 3)], p.More,
			newest, last, more)
	}
}

// TestQueryFullPageReadFails ends the context of a query of a full page at each step. The read past the page is its
// last step: a query whose context ended there must fail, never return the page without knowing whether more
// follow. The reading of 1000 rows checks the context too often for a sweep from 0, so a search finds the first
// count of checks with which the query succeeds; one check fewer ends the context in the read past the page.
func TestQueryFullPageReadFails(t *testing.T) {
	l := newLog(t)
	appendEntries(t, l, store.MaxAuditPage+2, serve)
	query := func(n int) (Page, error) {
		return l.Query(newFaultCtx(n), Filter{}, Cursor{After: 1}, store.MaxAuditPage)
	}
	lo, hi := 0, 1<<16
	if _, err := query(hi); err != nil {
		t.Fatalf("the query fails with a context that ends late: %v", err)
	}
	for lo < hi {
		if mid := (lo + hi) / 2; func() bool { _, err := query(mid); return err == nil }() {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	// More entries follow, so every page that the query returns says so. A swallowed error of the read past the page
	// returns the page at the first count that ends the context in that read, with More false.
	p, err := query(lo)
	if err != nil || !p.More || len(p.Entries) != store.MaxAuditPage {
		t.Errorf("the query with %d checks: %d entries, more %v, %v; want a full page with more", lo,
			len(p.Entries), p.More, err)
	}
	if _, err := query(lo - 1); err == nil {
		t.Errorf("the query succeeded with a context that ended at check %d", lo-1)
	}
}
