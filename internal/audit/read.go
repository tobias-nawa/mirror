// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// ErrFilter means a filter of a read is not valid. The message names the field for the screen.
var ErrFilter = errors.New("filter")

// ErrExportTooLarge means more entries match the filter of an export than ExportLimit. Export writes nothing.
var ErrExportTooLarge = errors.New("the export is too large")

// ExportLimit is the most entries of one export. A line has at most about 25 KiB (MaxDetails and the other field
// limits), so an export stays below about 25 GB; an operator exports a longer time in parts.
const ExportLimit = 1_000_000

// exportLimit is ExportLimit; the tests lower it.
var exportLimit = ExportLimit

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

// Export writes the entries that f selects to w as JSON Lines, the oldest first: one Entry in its JSON form per
// line. It ends at the newest entry that existed when it started, and it writes nothing when more than ExportLimit
// entries match. It reads in pages, so that writes go on during a long export. It returns the number of entries
// written.
func (l *Log) Export(ctx context.Context, f Filter, w io.Writer) (int, error) {
	sf, err := f.toStore()
	if err != nil {
		return 0, err
	}
	upTo, err := l.st.LastAuditID(ctx)
	if err != nil {
		return 0, err
	}
	n, err := l.st.CountAudit(ctx, sf, upTo, exportLimit+1)
	if err != nil {
		return 0, err
	}
	if n > exportLimit {
		return 0, fmt.Errorf("%w: more than %d entries match; export a shorter time range", ErrExportTooLarge,
			exportLimit)
	}
	enc := json.NewEncoder(w)
	written := 0
	for after := int64(0); upTo > 0; {
		rows, err := l.st.AuditEntries(ctx, sf, store.AuditPage{After: after, UpTo: upTo, Oldest: true,
			Limit: store.MaxAuditPage})
		if err != nil {
			return written, err
		}
		for _, r := range rows {
			if err := enc.Encode(fromStore(r)); err != nil {
				return written, fmt.Errorf("write the export of the audit log: %w", err)
			}
			written++
		}
		if len(rows) < store.MaxAuditPage {
			break
		}
		after = rows[len(rows)-1].ID
	}
	return written, nil
}

// Report is the result of Verify.
type Report struct {
	// Checked counts the entries whose hash was checked, up to the first break.
	Checked int64
	// First and Last are the earliest and the latest time of the checked entries.
	First, Last time.Time
	// Break is the first entry that does not fit the chain of its node, or nil when every chain is whole.
	Break *Break
}

// Break names the first entry that does not fit.
type Break struct {
	ID   int64
	Node string
	Seq  int64
	Time time.Time
	// Problem says what does not fit, such as "the entry does not match its hash: it was changed".
	Problem string
}

// Verify checks the hash chain of each node over the entries whose time is in the range of f; the other fields of
// f are not used. It changes nothing and writes no entry.
func (l *Log) Verify(ctx context.Context, f Filter) (Report, error) {
	sf, err := Filter{From: f.From, To: f.To}.toStore()
	if err != nil {
		return Report{}, err
	}
	c, err := l.st.VerifyAudit(ctx, sf)
	if err != nil {
		return Report{}, err
	}
	r := Report{Checked: c.Checked, First: c.First, Last: c.Last}
	if b := c.Break; b != nil {
		r.Break = &Break{ID: b.ID, Node: b.Node, Seq: b.Seq, Time: b.Time, Problem: b.Problem}
	}
	return r, nil
}
