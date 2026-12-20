// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"testing"

	"github.com/tobias-nawa/mirror/internal/store"
)

// TestQueryFullPage reads pages of store.MaxAuditPage entries, the largest a query allows, in both directions: each
// page is whole, and More says whether entries follow it.
func TestQueryFullPage(t *testing.T) {
	l := newLog(t)
	ctx := context.Background()
	const full = store.MaxAuditPage
	total := full + 2
	err := l.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		for i := range total {
			if _, err := l.Append(ctx, w, serve(i)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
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
		p, err := l.Query(ctx, Filter{}, c.cursor, full)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := ids(p)
		if got[0] != c.newest || got[len(got)-1] != c.last || int64(len(got)) != c.newest-c.last+1 ||
			p.More != c.more {
			t.Errorf("%s: %d entries %d to %d, more %v; want %d to %d, more %v", c.name, len(got), got[0],
				got[len(got)-1], p.More, c.newest, c.last, c.more)
		}
	}
	// The read past a full page is the last step of the query. A context that ends at its last check fails the
	// query; the reading of 1000 rows checks it too often for a sweep from 0, so a search finds the last check.
	query := func(n int) error {
		_, err := l.Query(newFaultCtx(n), Filter{}, Cursor{After: 2}, full)
		return err
	}
	lo, hi := 0, 1<<16
	if query(hi) != nil {
		t.Fatal("the query fails with a context that ends late")
	}
	for lo < hi {
		if mid := (lo + hi) / 2; query(mid) == nil {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	if lo == 0 || query(lo-1) == nil {
		t.Errorf("the query of a full page succeeded with a context that ended at check %d", lo-1)
	}
}
