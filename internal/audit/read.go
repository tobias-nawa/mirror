// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// ErrFilter means a filter of a read is not valid. The message names the field for the screen.
var ErrFilter = errors.New("filter")

// PageSize is the number of entries of a page when Query is given no size (docs/screens/audit-log.md).
const PageSize = 100

// Filter selects entries, as the filters of the audit log page do. A zero field selects every entry.
type Filter struct {
	// From is the first time, To the time after the last: From <= time < To.
	From, To time.Time
	Kind     Kind
	Code     string
	Mirror   string
	Package  string
	// Version is one exact version, never a pattern.
	Version string
	// Actor is a user, a token, the operator of the host, or a client address.
	Actor Actor
	// Address is the address of the client.
	Address netip.Addr
}

func (f Filter) toStore() (store.AuditFilter, error) {
	bad := func(format string, args ...any) (store.AuditFilter, error) {
		return store.AuditFilter{}, fmt.Errorf("%w: %s", ErrFilter, fmt.Sprintf(format, args...))
	}
	switch {
	case !f.From.IsZero() && !f.To.IsZero() && f.From.After(f.To):
		return bad("From is after To")
	case f.Kind != "" && !f.Kind.Known():
		return bad("%q is not a kind of entry", f.Kind)
	case strings.ContainsAny(f.Version, "*?[]^~<>=|, "):
		return bad("%q is not one exact version", f.Version)
	case f.Address.Zone() != "":
		return bad("the address has a zone")
	}
	for _, c := range []struct{ what, v string }{{"the code", f.Code}, {"the mirror", f.Mirror},
		{"the package", f.Package}, {"the version", f.Version}} {
		if err := checkText(c.what, c.v, maxName); err != nil {
			return bad("%v", err)
		}
	}
	sf := store.AuditFilter{From: f.From, To: f.To, Kind: string(f.Kind), Code: f.Code, Mirror: f.Mirror,
		Package: f.Package, Version: f.Version, Actor: f.Actor.text}
	if f.Address.IsValid() {
		sf.Address = f.Address.Unmap().String()
	}
	return sf, nil
}

// Cursor is the place of a page: the entries older than Before, or newer than After. The zero Cursor is the newest
// page. Ids only grow, so a page stays the same while entries are appended.
type Cursor struct {
	Before, After int64
}

// Page is one page of entries, the newest first.
type Page struct {
	Entries []Entry
	// More is true when more entries follow in the direction of the read: older ones after a read with Before or
	// the first page, newer ones after a read with After.
	More bool
}

// Query returns one page of the entries that f selects, the newest first. size is 1 to store.MaxAuditPage, or 0 for
// PageSize. It does not count the matches: a count costs as much as a read.
func (l *Log) Query(ctx context.Context, f Filter, c Cursor, size int) (Page, error) {
	if size == 0 {
		size = PageSize
	}
	if c.Before < 0 || c.After < 0 || (c.Before > 0 && c.After > 0) {
		return Page{}, errors.New("read the audit log: a cursor has either Before or After")
	}
	sf, err := f.toStore()
	if err != nil {
		return Page{}, err
	}
	if size < 1 || size > store.MaxAuditPage {
		return Page{}, fmt.Errorf("read the audit log: a page has 1 to %d entries, not %d", store.MaxAuditPage, size)
	}
	// One entry more than the page tells whether more follow.
	rows, err := l.st.AuditEntries(ctx, sf, store.AuditPage{Before: c.Before, After: c.After, Oldest: c.After > 0,
		Limit: size + 1})
	if err != nil {
		return Page{}, err
	}
	p := Page{More: len(rows) > size}
	rows = rows[:min(len(rows), size)]
	p.Entries = make([]Entry, 0, len(rows))
	for _, r := range rows {
		p.Entries = append(p.Entries, fromStore(r))
	}
	if c.After > 0 {
		// The read went from old to new; a page shows the newest first.
		for i, j := 0, len(p.Entries)-1; i < j; i, j = i+1, j-1 {
			p.Entries[i], p.Entries[j] = p.Entries[j], p.Entries[i]
		}
	}
	return p, nil
}

// Entry returns the entry with seq on node, or an error that wraps store.ErrNotFound.
func (l *Log) Entry(ctx context.Context, node string, seq int64) (Entry, error) {
	r, err := l.st.AuditEntryAt(ctx, node, seq)
	if err != nil {
		return Entry{}, err
	}
	return fromStore(r), nil
}
