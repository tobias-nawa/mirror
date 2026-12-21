// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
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
	// Kinds selects the entries of any of these kinds, as well as Kind; empty selects every kind.
	Kinds   []Kind
	Code    string
	Mirror  string
	Package string
	// Version is one exact version, never a pattern.
	Version string
	// Actor is a user, a token, the operator of the host, or a client address.
	Actor Actor
	// UserAndTokens selects the entries of the user with this id and of every personal token of the user, as well
	// as Actor; 0 selects every actor.
	UserAndTokens int64
	// Address is the address of the client.
	Address netip.Addr
}

func (f Filter) toStore() (store.AuditFilter, error) {
	if err := f.check(); err != nil {
		return store.AuditFilter{}, fmt.Errorf("%w: %s", ErrFilter, err)
	}
	bad := func(format string, args ...any) (store.AuditFilter, error) {
		return store.AuditFilter{}, fmt.Errorf("%w: %s", ErrFilter, fmt.Sprintf(format, args...))
	}
	for _, c := range []struct{ what, v string }{{"the code", f.Code}, {"the mirror", f.Mirror},
		{"the package", f.Package}, {"the version", f.Version}} {
		if err := checkText(c.what, c.v, maxName); err != nil {
			return bad("%v", err)
		}
	}
	sf := store.AuditFilter{From: f.From, To: f.To, Kind: string(f.Kind), Code: f.Code, Mirror: f.Mirror,
		Package: f.Package, Version: f.Version, Actor: f.Actor.text, UserAndTokens: f.UserAndTokens}
	for _, k := range f.Kinds {
		sf.Kinds = append(sf.Kinds, string(k))
	}
	if f.Address.IsValid() {
		sf.Address = f.Address.Unmap().String()
	}
	return sf, nil
}

// check returns the reason f selects nothing that the database can answer, or nil.
func (f Filter) check() error {
	switch {
	case !f.From.IsZero() && !f.To.IsZero() && f.From.After(f.To):
		return errors.New("From is after To")
	case outsideYears(f.From) || outsideYears(f.To):
		return errors.New("a time is outside the years 1 to 9999")
	case f.UserAndTokens < 0:
		return fmt.Errorf("user %d; an id starts at 1", f.UserAndTokens)
	case f.Kind != "" && !f.Kind.Known():
		return fmt.Errorf("%q is not a kind of entry", f.Kind)
	case slices.ContainsFunc(f.Kinds, func(k Kind) bool { return !k.Known() }):
		return errors.New("a kind of the list is not a kind of entry")
	case strings.ContainsAny(f.Version, "*?[]^~<>=|, "):
		return fmt.Errorf("%q is not one exact version", f.Version)
	case f.Address.Zone() != "":
		return errors.New("the address has a zone")
	}
	return nil
}

// outsideYears reports whether t is set and outside the years that the database stores (RFC 3339 has four digits).
func outsideYears(t time.Time) bool {
	return !t.IsZero() && (t.Year() < 1 || t.Year() > 9999)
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
	page := store.AuditPage{Before: c.Before, After: c.After, Oldest: c.After > 0, Limit: min(size+1, store.MaxAuditPage)}
	rows, err := l.entries(ctx, sf, page)
	if err != nil {
		return Page{}, err
	}
	more, err := l.more(ctx, sf, page, rows, size)
	if err != nil {
		return Page{}, err
	}
	p := Page{More: more}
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

// Latest returns the newest entry that f selects of each mirror, package, and version, the newest first, at most
// limit of them (1 to store.MaxAuditLatest).
func (l *Log) Latest(ctx context.Context, f Filter, limit int) ([]Entry, error) {
	sf, err := f.toStore()
	if err != nil {
		return nil, err
	}
	rows, err := l.st.LatestAuditEntries(ctx, sf, limit)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromStore(r))
	}
	return out, nil
}

// Entry returns the entry with seq on node, or an error that wraps store.ErrNotFound.
func (l *Log) Entry(ctx context.Context, node string, seq int64) (Entry, error) {
	r, err := l.st.AuditEntryAt(ctx, node, seq)
	if err != nil {
		return Entry{}, err
	}
	return fromStore(r), nil
}

// more reports whether entries follow the page of size in rows, which page read. One row more than the page tells.
// A page of store.MaxAuditPage cannot read that row, because the store returns no more in one read, so a second
// read of one row past the last entry tells.
func (l *Log) more(ctx context.Context, sf store.AuditFilter, page store.AuditPage, rows []store.AuditEntry,
	size int) (bool, error) {
	if len(rows) > size {
		return true, nil
	}
	if len(rows) < size || page.Limit > size {
		return false, nil
	}
	next := store.AuditPage{Oldest: page.Oldest, Limit: 1}
	if page.Oldest {
		next.After = rows[len(rows)-1].ID
	} else {
		next.Before = rows[len(rows)-1].ID
	}
	after, err := l.entries(ctx, sf, next)
	if err != nil {
		return false, err
	}
	return len(after) > 0, nil
}
