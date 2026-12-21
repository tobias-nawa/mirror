// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// AuditCheck is the result of VerifyAudit.
type AuditCheck struct {
	// Checked counts the entries whose hash was checked, up to the break of each node.
	Checked int64
	// First and Last are the earliest and the latest time of the checked entries.
	First, Last time.Time
	// Break is the earliest entry by time that does not fit, or nil when every chain is whole.
	Break *AuditBreak
	// progress gets Checked after each entry, for a reader while the check runs.
	progress *atomic.Int64
}

// AuditBreak names an entry that does not fit the chain of its node.
type AuditBreak struct {
	// ID is 0 when the entry is missing: the chain ends before a known head. Time is then the time of the newest
	// entry of the node that is left.
	ID   int64
	Node string
	Seq  int64
	Time time.Time
	// Problem says what does not fit.
	Problem string
}

// AuditHead is the newest entry of a node: its sequence number and its hash. An export ends with the heads, so a
// later check finds entries that were removed from the end of a chain, which the chain itself cannot show
// (decision 0027).
type AuditHead struct {
	Node string
	Seq  int64
	Sum  [32]byte
}

// AuditHeads returns the head of each node, among the entries with an id up to upTo, or among all for 0.
func (s *Store) AuditHeads(ctx context.Context, upTo int64) ([]AuditHead, error) {
	where, args := AuditFilter{}.where(AuditPage{UpTo: upTo})
	// With max(), SQLite takes the other columns from the row of the maximum
	// (https://www.sqlite.org/lang_select.html#bare_columns_in_an_aggregate_query).
	rows, err := s.db.QueryContext(ctx, "SELECT node, max(seq), sha256 FROM audit_log"+where+
		" GROUP BY node ORDER BY node", args...)
	if err != nil {
		return nil, fmt.Errorf("read the heads of the audit log: %w", err)
	}
	defer rows.Close()
	var heads []AuditHead
	for rows.Next() {
		var h AuditHead
		var sum []byte
		if err := rows.Scan(&h.Node, &h.Seq, &sum); err != nil {
			return nil, fmt.Errorf("read the heads of the audit log: %w", err)
		}
		copy(h.Sum[:], sum)
		heads = append(heads, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the heads of the audit log: %w", err)
	}
	return heads, nil
}

// auditSpan is the first and the last sequence number of one node in a time range.
type auditSpan struct {
	node        string
	first, last int64
}

// VerifyAudit checks the hash chain of every node over the entries whose time is in f.From to f.To; the other
// fields of f are not used. For each node it checks every entry from the first to the last one in the range, with
// the entries between them that a changed clock put outside the range, and the link to the entry before the first.
// Each head of known, from an earlier export, must still be in the chain with the same hash. It reads in pages, so
// that writes go on during a long check.
func (s *Store) VerifyAudit(ctx context.Context, f AuditFilter, known []AuditHead) (AuditCheck, error) {
	return s.VerifyAuditCounting(ctx, f, known, nil)
}

// VerifyAuditCounting is VerifyAudit, and stores the number of checked entries in progress as it goes, so the job of
// a long check can show it. A nil progress counts nothing.
func (s *Store) VerifyAuditCounting(ctx context.Context, f AuditFilter, known []AuditHead, progress *atomic.Int64) (
	AuditCheck, error) {
	if err := f.check(); err != nil {
		return AuditCheck{}, fmt.Errorf("check the audit log: %w", err)
	}
	for _, h := range known {
		if h.Node == "" || h.Seq < 1 {
			return AuditCheck{}, errors.New("check the audit log: a known head needs a node and a sequence number")
		}
	}
	spans, err := s.auditSpans(ctx, AuditFilter{From: f.From, To: f.To})
	if err != nil {
		return AuditCheck{}, fmt.Errorf("check the audit log: %w", err)
	}
	c := AuditCheck{progress: progress}
	for _, sp := range spans {
		b, err := s.verifySpan(ctx, sp, &c)
		if err != nil {
			return AuditCheck{}, fmt.Errorf("check the audit log of node %s: %w", sp.node, err)
		}
		c.keepEarliest(b)
	}
	for _, h := range known {
		b, err := s.checkHead(ctx, h)
		if err != nil {
			return AuditCheck{}, fmt.Errorf("check the audit log of node %s: %w", h.Node, err)
		}
		c.keepEarliest(b)
	}
	c.progress = nil
	return c, nil
}

func (s *Store) auditSpans(ctx context.Context, f AuditFilter) ([]auditSpan, error) {
	where, args := f.where(AuditPage{})
	rows, err := s.db.QueryContext(ctx, "SELECT node, min(seq), max(seq) FROM audit_log"+where+
		" GROUP BY node ORDER BY node", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var spans []auditSpan
	for rows.Next() {
		var sp auditSpan
		if err := rows.Scan(&sp.node, &sp.first, &sp.last); err != nil {
			return nil, err
		}
		spans = append(spans, sp)
	}
	return spans, rows.Err()
}

// auditBySeq returns the entry of node with sequence number seq, or nil when it is missing.
func (s *Store) auditBySeq(ctx context.Context, node string, seq int64) (*AuditEntry, error) {
	rows, err := s.auditRows(ctx, "SELECT "+auditColumns+" FROM audit_log WHERE node = ? AND seq = ?", node, seq)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

// verifySpan checks the entries of one node from sp.first to sp.last, adds them to c, and returns the first one
// that does not fit, or nil.
func (s *Store) verifySpan(ctx context.Context, sp auditSpan, c *AuditCheck) (*AuditBreak, error) {
	// before is the entry before the next one to check; nil before sequence 1.
	var before *AuditEntry
	if sp.first > 1 {
		var err error
		if before, err = s.auditBySeq(ctx, sp.node, sp.first-1); err != nil {
			return nil, err
		}
		if before == nil {
			first, err := s.auditBySeq(ctx, sp.node, sp.first)
			if err != nil || first == nil {
				return nil, errors.Join(err, fmt.Errorf("sequence %d is gone", sp.first))
			}
			return auditBreak(*first, fmt.Sprintf("the entries before sequence %d are missing", sp.first)), nil
		}
	}
	for next := sp.first; next <= sp.last; {
		page, err := s.auditRows(ctx, "SELECT "+auditColumns+" FROM audit_log WHERE node = ? AND seq >= ? "+
			"AND seq <= ? ORDER BY seq LIMIT ?", sp.node, next, sp.last, MaxAuditPage)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			return nil, fmt.Errorf("sequence %d to %d are gone", next, sp.last)
		}
		for i := range page {
			if b := checkLink(page[i], next, before); b != nil {
				return b, nil
			}
			c.add(page[i])
			before, next = &page[i], page[i].Seq+1
		}
	}
	return nil, nil
}

// checkLink returns the break at e or at the entry before it, or nil when e has the sequence number want, names
// the hash of before, and matches its own hash. When e matches its own hash and only the link fails, the entry
// before was changed and its hash computed again, so the break is there: the first entry whose content no longer
// fits.
func checkLink(e AuditEntry, want int64, before *AuditEntry) *AuditBreak {
	var prev [32]byte
	if before != nil {
		prev = before.Sum
	}
	whole := auditSum(e) == e.Sum
	switch {
	case e.Seq != want:
		return auditBreak(e, fmt.Sprintf("sequence %d follows %d: entries are missing", e.Seq, want-1))
	case e.Prev != prev && whole && before != nil:
		return auditBreak(*before, "the entry does not match the hash that the next entry names: it was changed")
	case e.Prev != prev:
		return auditBreak(e, "the hash of the entry before does not match it")
	case !whole:
		return auditBreak(e, "the entry does not match its hash: it was changed")
	}
	return nil
}

// checkHead returns a break when the chain of h.Node ends before h or has another entry at its place.
func (s *Store) checkHead(ctx context.Context, h AuditHead) (*AuditBreak, error) {
	e, err := s.auditBySeq(ctx, h.Node, h.Seq)
	if err != nil {
		return nil, err
	}
	if e != nil {
		if e.Sum != h.Sum {
			return auditBreak(*e, "the entry differs from the head of the export"), nil
		}
		return nil, nil
	}
	b := &AuditBreak{Node: h.Node, Seq: h.Seq,
		Problem: fmt.Sprintf("the chain ends before sequence %d, the head of the export: entries were removed", h.Seq)}
	var at int64
	err = s.db.QueryRowContext(ctx, "SELECT at FROM audit_log WHERE node = ? ORDER BY seq DESC LIMIT 1",
		h.Node).Scan(&at)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		b.Time = fromMicros(at)
	}
	return b, nil
}

func auditBreak(e AuditEntry, problem string) *AuditBreak {
	return &AuditBreak{ID: e.ID, Node: e.Node, Seq: e.Seq, Time: e.Time, Problem: problem}
}

// keepEarliest keeps b when it is earlier than the break that c has, by time and then by id.
func (c *AuditCheck) keepEarliest(b *AuditBreak) {
	if b == nil {
		return
	}
	if c.Break == nil || b.Time.Before(c.Break.Time) || (b.Time.Equal(c.Break.Time) && b.ID < c.Break.ID) {
		c.Break = b
	}
}

func (c *AuditCheck) add(e AuditEntry) {
	c.Checked++
	if c.progress != nil {
		c.progress.Store(c.Checked)
	}
	if c.First.IsZero() || e.Time.Before(c.First) {
		c.First = e.Time
	}
	if e.Time.After(c.Last) {
		c.Last = e.Time
	}
}
