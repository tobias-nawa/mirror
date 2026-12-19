// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// FeedOf turns the malware feed into the Feed of the core. A version that a record reports or cannot rule out is
// listed; the feed's own staleness answer is unknown, so check 3 blocks it with feed-unavailable.
func FeedOf(f *feed.Feed) Feed { return feedLink{f: f} }

type feedLink struct{ f *feed.Feed }

func (l feedLink) Lookup(ctx context.Context, typ, pkg, version string) (policy.Feed, error) {
	a, err := l.f.Lookup(ctx, typ, pkg, version)
	if err != nil {
		return policy.Feed{}, err
	}
	out := policy.Feed{ReadAt: a.ReadAt}
	switch a.Status {
	case feed.Reported, feed.NotEvaluated:
		out.Status = policy.FeedListed
	case feed.NotReported:
		out.Status = policy.FeedNotListed
	}
	return out, nil
}

// LastRead returns the time of the last complete read of the feed data of every package type.
func (l feedLink) LastRead(ctx context.Context) (time.Time, error) { return l.f.LastRead(ctx) }

// Limits of the feed.update entry, well inside audit.MaxDetails.
const (
	maxNotedRecords = 100
	maxNotedError   = 2000
)

// FeedAudit writes the audit log entries of the feed: malware.mark with each new quarantine mark, in its
// transaction, and feed.update after each update of a package type, in the transaction that removes the records
// that are gone. now is the clock of feed.update. The note removed_records lists at most maxNotedRecords ids;
// removed counts them all.
func FeedAudit(log *audit.Log, now func() time.Time) feed.Auditor {
	return feedAudit{log: log, now: now}
}

type feedAudit struct {
	log *audit.Log
	now func() time.Time
}

func (a feedAudit) Marked(ctx context.Context, ag *store.Agreed, m store.QuarantineMark) error {
	_, err := a.log.Append(ctx, ag.AuditLog(), audit.Event{Time: m.MarkedAt, Kind: audit.MalwareMark,
		Actor: audit.System, Package: m.Package, Version: m.Version, Code: string(policy.CodeMalware),
		Notes: []audit.Note{{Name: "type", Value: m.Type}, {Name: "report", Value: m.Report},
			{Name: "sha256", Value: hex.EncodeToString(m.SHA256[:])}}})
	return err
}

func (a feedAudit) Updated(ctx context.Context, ag *store.Agreed, r feed.Result) error {
	notes := []audit.Note{
		{Name: "type", Value: r.Type}, {Name: "ecosystem", Value: r.Ecosystem},
		{Name: "archive", Value: strconv.FormatBool(r.Archive)}, {Name: "stored", Value: strconv.Itoa(r.Stored)},
		{Name: "removed", Value: strconv.Itoa(len(r.Removed))}, {Name: "marked", Value: strconv.Itoa(r.Marked)},
	}
	if n := len(r.Removed); n > 0 {
		notes = append(notes, audit.Note{Name: "removed_records",
			Value: strings.Join(r.Removed[:min(n, maxNotedRecords)], " ")})
	}
	if r.Skipped > 0 {
		notes = append(notes, audit.Note{Name: "skipped", Value: strconv.Itoa(r.Skipped)})
	}
	if n := len(r.Unreadable); n > 0 {
		notes = append(notes, audit.Note{Name: "unreadable", Value: strconv.Itoa(n)},
			audit.Note{Name: "unreadable_records", Value: strings.Join(r.Unreadable[:min(n, maxNotedRecords)], " ")})
	}
	code := ""
	if r.Err != nil {
		code = string(policy.CodeFeedUnavailable)
		notes = append(notes, audit.Note{Name: "error", Value: printable(r.Err.Error(), maxNotedError)})
	}
	_, err := a.log.Append(ctx, ag.AuditLog(), audit.Event{Time: a.now(), Kind: audit.FeedUpdate,
		Actor: audit.System, Code: code, Notes: notes})
	return err
}

// printable keeps the printable ASCII of s, at most limit bytes, so an error text never makes the audit log refuse
// the entry: the audit log refuses control characters.
func printable(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
	return s[:min(len(s), limit)]
}
