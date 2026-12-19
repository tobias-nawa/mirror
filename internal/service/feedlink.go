// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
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

// partReserve is the room an entry keeps for the notes part and removed_records around the ids: their names, the
// JSON around them, and a part number of up to 20 digits on each side of "of".
const partReserve = 128

// FeedAudit writes the audit log entries of the feed: malware.mark with each new quarantine mark, in its
// transaction, and feed.update after each update of a package type, in the transaction that removes the records
// that are gone. now is the clock of feed.update. The note removed_records names every removed id: when they do not
// fit in one entry under audit.MaxDetails, the update writes more feed.update entries, numbered by the note part.
// The note unreadable_records lists at most maxNotedRecords ids; unreadable counts them all.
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

// Updated writes the entries of one update in the transaction of ag: the first with the counts, the error, and the
// ids that fit after them, and one more for each further part of the removed ids.
func (a feedAudit) Updated(ctx context.Context, ag *store.Agreed, r feed.Result) error {
	first := updateNotes(r)
	next := []audit.Note{{Name: "type", Value: r.Type}, {Name: "ecosystem", Value: r.Ecosystem}}
	parts := splitIDs(r.Removed, audit.MaxDetails-notesSize(first)-partReserve,
		audit.MaxDetails-notesSize(next)-partReserve)
	code := ""
	if r.Err != nil {
		code = string(policy.CodeFeedUnavailable)
	}
	now := a.now()
	for i, ids := range parts {
		notes := next
		if i == 0 {
			notes = first
		}
		if len(parts) > 1 {
			notes = append(slices.Clip(notes), audit.Note{Name: "part",
				Value: strconv.Itoa(i+1) + " of " + strconv.Itoa(len(parts))})
		}
		if len(ids) > 0 {
			notes = append(slices.Clip(notes), audit.Note{Name: "removed_records", Value: strings.Join(ids, " ")})
		}
		_, err := a.log.Append(ctx, ag.AuditLog(), audit.Event{Time: now, Kind: audit.FeedUpdate,
			Actor: audit.System, Code: code, Notes: notes})
		if err != nil {
			return err
		}
	}
	return nil
}

// updateNotes returns the notes of the first entry of an update, without the removed ids.
func updateNotes(r feed.Result) []audit.Note {
	notes := []audit.Note{
		{Name: "type", Value: r.Type}, {Name: "ecosystem", Value: r.Ecosystem},
		{Name: "archive", Value: strconv.FormatBool(r.Archive)}, {Name: "stored", Value: strconv.Itoa(r.Stored)},
		{Name: "removed", Value: strconv.Itoa(len(r.Removed))}, {Name: "marked", Value: strconv.Itoa(r.Marked)},
	}
	if r.Skipped > 0 {
		notes = append(notes, audit.Note{Name: "skipped", Value: strconv.Itoa(r.Skipped)})
	}
	if n := len(r.Unreadable); n > 0 {
		notes = append(notes, audit.Note{Name: "unreadable", Value: strconv.Itoa(n)},
			audit.Note{Name: "unreadable_records", Value: strings.Join(r.Unreadable[:min(n, maxNotedRecords)], " ")})
	}
	if r.Err != nil {
		notes = append(notes, audit.Note{Name: "error", Value: printable(r.Err.Error(), maxNotedError)})
	}
	return notes
}

// notesSize returns the bytes of the JSON of notes in the details of an entry.
func notesSize(notes []audit.Note) int {
	b, _ := json.Marshal(struct { // a note is strings only, which always encode
		Notes []audit.Note `json:"notes"`
	}{notes})
	return len(b)
}

// splitIDs splits ids into parts whose JSON text, joined by spaces, has at most firstRoom bytes in the first part
// and nextRoom in each other. It returns one part at least, which is empty when ids is, and puts one id in each
// part after the first even when it does not fit, so the split ends; Append then refuses the entry.
func splitIDs(ids []string, firstRoom, nextRoom int) [][]string {
	parts := [][]string{nil}
	used, room := 0, firstRoom
	for _, id := range ids {
		b, _ := json.Marshal(id) // a string always encodes
		size := len(b) - 2 + 1   // the text without the quotes, and a space before the next id
		last := len(parts) - 1
		if used+size > room+1 && (len(parts[last]) > 0 || last == 0) {
			parts = append(parts, nil)
			last++
			used, room = 0, nextRoom
		}
		parts[last] = append(parts[last], id)
		used += size
	}
	return parts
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
