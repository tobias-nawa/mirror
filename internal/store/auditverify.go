// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// AuditCheck is the result of VerifyAudit.
type AuditCheck struct {
	// Checked counts the entries whose hash was checked, up to the first break.
	Checked int64
	// First and Last are the earliest and the latest time of the checked entries.
	First, Last time.Time
	// Break is the first entry that does not fit the chain, or nil when the chain is whole.
	Break *AuditBreak
}

// AuditBreak names the first entry that does not fit the chain of its node.
type AuditBreak struct {
	ID   int64
	Node string
	Seq  int64
	Time time.Time
	// Problem says what does not fit.
	Problem string
}

// auditSpan is the first and the last sequence number of one node in a time range.
type auditSpan struct {
	node        string
	first, last int64
}

// VerifyAudit checks the hash chain of every node over the entries whose time is in f.From to f.To; the other
// fields of f are not used. For each node it checks every entry from the first to the last one in the range,
// with the entries between them that a changed clock put outside the range, and the link to the entry before the
// first. It stops at the first break. It reads in pages, so that writes go on during a long check.
func (s *Store) VerifyAudit(ctx context.Context, f AuditFilter) (AuditCheck, error) {
	if err := f.check(); err != nil {
		return AuditCheck{}, fmt.Errorf("check the audit log: %w", err)
	}
	spans, err := s.auditSpans(ctx, AuditFilter{From: f.From, To: f.To})
	if err != nil {
		return AuditCheck{}, fmt.Errorf("check the audit log: %w", err)
	}
	var c AuditCheck
	for _, sp := range spans {
		if err := s.verifySpan(ctx, sp, &c); err != nil {
			return AuditCheck{}, fmt.Errorf("check the audit log of node %s: %w", sp.node, err)
		}
		if c.Break != nil {
			break
		}
	}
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

// verifySpan checks the entries of one node from sp.first to sp.last and adds them to c. It sets c.Break at the
// first entry that does not fit.
func (s *Store) verifySpan(ctx context.Context, sp auditSpan, c *AuditCheck) error {
	prev, err := s.auditAnchor(ctx, sp)
	if errors.Is(err, ErrNotFound) {
		first, err := s.auditRows(ctx, "SELECT "+auditColumns+" FROM audit_log WHERE node = ? AND seq = ?",
			sp.node, sp.first)
		if err != nil {
			return err
		}
		if len(first) != 1 {
			return fmt.Errorf("sequence %d is gone", sp.first)
		}
		c.Break = auditBreak(first[0], fmt.Sprintf("the entries before sequence %d are missing", sp.first))
		return nil
	}
	if err != nil {
		return err
	}
	next := sp.first
	for next <= sp.last {
		page, err := s.auditRows(ctx, "SELECT "+auditColumns+" FROM audit_log WHERE node = ? AND seq >= ? "+
			"AND seq <= ? ORDER BY seq LIMIT ?", sp.node, next, sp.last, MaxAuditPage)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return fmt.Errorf("sequence %d to %d are gone", next, sp.last)
		}
		for _, e := range page {
			if b := checkLink(e, next, prev); b != nil {
				c.Break = b
				return nil
			}
			c.add(e)
			prev, next = e.Sum, e.Seq+1
		}
	}
	return nil
}

// auditAnchor returns the hash that the first entry of sp must name as the entry before it: 32 zero bytes for
// sequence 1, else the stored hash of the entry before. That entry is outside the range, so its own hash is not
// checked here. It returns ErrNotFound when that entry is missing.
func (s *Store) auditAnchor(ctx context.Context, sp auditSpan) ([32]byte, error) {
	var anchor [32]byte
	if sp.first == 1 {
		return anchor, nil
	}
	var sum []byte
	err := s.db.QueryRowContext(ctx, "SELECT sha256 FROM audit_log WHERE node = ? AND seq = ?", sp.node,
		sp.first-1).Scan(&sum)
	if errors.Is(err, sql.ErrNoRows) {
		return anchor, ErrNotFound
	}
	if err != nil {
		return anchor, err
	}
	copy(anchor[:], sum)
	return anchor, nil
}

// checkLink returns the break of e, or nil when e has the sequence number want, names prev as the entry before it,
// and matches its own hash.
func checkLink(e AuditEntry, want int64, prev [32]byte) *AuditBreak {
	switch {
	case e.Seq != want:
		return auditBreak(e, fmt.Sprintf("sequence %d follows %d: entries are missing", e.Seq, want-1))
	case e.Prev != prev:
		return auditBreak(e, "the hash of the entry before does not match it")
	case auditSum(e) != e.Sum:
		return auditBreak(e, "the entry does not match its hash: it was changed")
	}
	return nil
}

func auditBreak(e AuditEntry, problem string) *AuditBreak {
	return &AuditBreak{ID: e.ID, Node: e.Node, Seq: e.Seq, Time: e.Time, Problem: problem}
}

func (c *AuditCheck) add(e AuditEntry) {
	c.Checked++
	if c.First.IsZero() || e.Time.Before(c.First) {
		c.First = e.Time
	}
	if e.Time.After(c.Last) {
		c.Last = e.Time
	}
}
