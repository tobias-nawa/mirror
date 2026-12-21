// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"errors"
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
	t.Parallel()
	l := newLog(t)
	const full = store.MaxAuditPage
	total := full + 2
	appendEntries(t, l, total, serve)
	for _, c := range []pageCase{
		{"newest page", Filter{}, Cursor{}, int64(total), 3, true},
		{"older page, exactly full", Filter{}, Cursor{Before: int64(total) - 1}, int64(total) - 2, 1, false},
		{"older page, not full", Filter{}, Cursor{Before: 3}, 2, 1, false},
		{"newer page", Filter{}, Cursor{After: 1}, int64(full) + 1, 2, true},
		{"newer page, exactly full", Filter{}, Cursor{After: 2}, int64(total), 3, false},
	} {
		c.check(t, l)
	}
}

// TestQueryFullPageFiltered reads a full page of matching entries with only entries that do not match before and
// after it: no matching entry follows in either direction, so More is false.
func TestQueryFullPageFiltered(t *testing.T) {
	t.Parallel()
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
	for _, c := range []pageCase{
		{"newest page", f, Cursor{}, int64(full) + 1, 2, false},
		{"newer page", f, Cursor{After: 1}, int64(full) + 1, 2, false},
	} {
		c.check(t, l)
	}
}

// pageCase is a query of a full page and the page it must return: the ids newest down to last without a gap, and
// More.
type pageCase struct {
	name         string
	filter       Filter
	cursor       Cursor
	newest, last int64
	more         bool
}

func (c pageCase) check(t *testing.T, l *Log) {
	t.Helper()
	p, err := l.Query(context.Background(), c.filter, c.cursor, store.MaxAuditPage)
	if err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	got := ids(p)
	if len(got) == 0 || got[0] != c.newest || got[len(got)-1] != c.last || int64(len(got)) != c.newest-c.last+1 ||
		p.More != c.more {
		t.Errorf("%s: entries %v..., more %v; want %d to %d, more %v", c.name, got[:min(len(got), 3)], p.More,
			c.newest, c.last, c.more)
	}
}

// TestQueryFullPageReadFails makes the second read of a query of a full page fail, the read past the page that
// tells whether more follow. The query fails with that error, never returns the page without knowing.
func TestQueryFullPageReadFails(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	appendEntries(t, l, store.MaxAuditPage+2, serve)
	errRead := errors.New("the second read failed")
	reads := 0
	l.entries = func(ctx context.Context, f store.AuditFilter, p store.AuditPage) ([]store.AuditEntry, error) {
		reads++
		if reads == 2 {
			return nil, errRead
		}
		return l.st.AuditEntries(ctx, f, p)
	}
	for _, c := range []Cursor{{}, {After: 1}} {
		reads = 0
		if _, err := l.Query(context.Background(), Filter{}, c, store.MaxAuditPage); !errors.Is(err, errRead) ||
			reads != 2 {
			t.Errorf("cursor %+v: %v after %d reads, want the error of the second read", c, err, reads)
		}
	}
}
