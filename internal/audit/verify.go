// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// Report is the result of Verify.
type Report struct {
	// Checked counts the entries whose hash was checked, up to the break of each node.
	Checked int64
	// First and Last are the earliest and the latest time of the checked entries.
	First, Last time.Time
	// Break is the earliest entry by time that does not fit, or nil when every chain is whole.
	Break *Break
}

// Break names an entry that does not fit the chain of its node.
type Break struct {
	// ID is 0 when the entry is missing: the chain ends before a known head. Time is then the time of the newest
	// entry of the node that is left.
	ID   int64
	Node string
	Seq  int64
	Time time.Time
	// Problem says what does not fit, such as "the entry does not match its hash: it was changed".
	Problem string
}

// Verify checks the hash chain of each node over the entries whose time is in the range of f; the other fields of
// f are not used. Each of known, the heads of an earlier export, must still be in its chain with the same hash.
// Verify changes nothing and writes no entry.
func (l *Log) Verify(ctx context.Context, f Filter, known ...Head) (Report, error) {
	return l.VerifyCounting(ctx, f, nil, known...)
}

// VerifyCounting is Verify, and stores the number of checked entries in progress as it goes; nil counts nothing.
func (l *Log) VerifyCounting(ctx context.Context, f Filter, progress *atomic.Int64, known ...Head) (Report, error) {
	sf, err := Filter{From: f.From, To: f.To}.toStore()
	if err != nil {
		return Report{}, err
	}
	heads := make([]store.AuditHead, 0, len(known))
	for _, h := range known {
		heads = append(heads, store.AuditHead{Node: h.Node, Seq: h.Seq, Sum: h.Hash})
	}
	c, err := l.st.VerifyAuditCounting(ctx, sf, heads, progress)
	if err != nil {
		return Report{}, err
	}
	r := Report{Checked: c.Checked, First: c.First, Last: c.Last}
	if b := c.Break; b != nil {
		r.Break = &Break{ID: b.ID, Node: b.Node, Seq: b.Seq, Time: b.Time, Problem: b.Problem}
	}
	return r, nil
}
