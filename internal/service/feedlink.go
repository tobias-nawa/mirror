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

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// Feed answers check 3 of the policy model: whether the malware feed lists a version, and when the feed was last
// read. FeedOf turns the malware feed of internal/feed into one.
type Feed interface {
	// Lookup returns what the feed data says about one version. typ is the package type, pkg the name as the
	// adapter reports it. An error blocks the version with feed-unavailable.
	Lookup(ctx context.Context, typ, pkg, version string) (policy.Feed, error)
}

// noFeed is the feed of a core that has none: it was never read, so every version is blocked with
// feed-unavailable.
type noFeed struct{}

func (noFeed) Lookup(context.Context, string, string, string) (policy.Feed, error) {
	return policy.Feed{}, nil
}

// lookupFeed asks the feed and turns an error into the unknown state, which blocks.
func (r *request) lookupFeed(ctx context.Context, pkg, version string) policy.Feed {
	f, err := r.c.feed.Lookup(ctx, r.m.typ, pkg, version)
	if err != nil {
		r.c.logger.Warn("the feed lookup failed", "mirror", r.m.name, "error", logErr(err))
		return policy.Feed{}
	}
	return f
}

// FeedOf turns the malware feed into the Feed of the core. A version that a record reports or cannot rule out is
// listed; the feed's own staleness answer is unknown, so check 3 blocks it with feed-unavailable.
func FeedOf(f *feed.Feed) Feed { return feedLink{f: f} }

type feedLink struct{ f *feed.Feed }

func (l feedLink) Lookup(ctx context.Context, typ, pkg, version string) (policy.Feed, error) {
	a, err := l.f.Lookup(ctx, typ, pkg, version)
	if err != nil {
		return policy.Feed{}, err
	}
	return feedStatus(a), nil
}

// feedStatus is the answer of the feed as check 3 reads it, with the ids of the records that list the version, so
// that a release counts only for the reports it answered.
func feedStatus(a feed.Answer) policy.Feed {
	out := policy.Feed{ReadAt: a.ReadAt, Reports: slices.Clone(a.Reports)}
	switch a.Status {
	case feed.Reported, feed.NotEvaluated:
		out.Status = policy.FeedListed
	case feed.NotReported:
		out.Status = policy.FeedNotListed
	}
	return out
}

// LastRead returns the time of the last complete read of the feed data of every package type.
func (l feedLink) LastRead(ctx context.Context) (time.Time, error) { return l.f.LastRead(ctx) }

// maxNotedError bounds the error text of a feed.update entry, well inside audit.MaxDetails.
const maxNotedError = 2000

// partReserve is the room an entry keeps for the note part: its name, the JSON around it, and a part number of up
// to 20 digits on each side of "of".
const partReserve = 96

// noteOverhead is the JSON around a note besides its name and value: {"name":"","value":""} and a comma.
const noteOverhead = len(`,{"name":"","value":""}`)

// FeedAudit writes the audit log entries of the feed: malware.mark with each new quarantine mark, in its
// transaction, and feed.update after each update of a package type, in the transaction that removes the records
// that are gone. now is the clock of feed.update. The notes removed_records and unreadable_records name every id:
// when they do not fit in one entry under audit.MaxDetails, the update writes more feed.update entries, numbered by
// the note part.
func FeedAudit(log *audit.Log, now func() time.Time) feed.Auditor {
	return feedAudit{log: log, now: now}
}

// FeedAuditWithAlerts is FeedAudit that also keeps the feed alerts of each package type in the transaction of its
// feed.update entry: it raises feed-update-failed, feed-record-skipped, and feed-record-unreadable, and clears
// feed-update-failed after an update that succeeded and feed-record-unreadable once no stored record of the type
// is unreadable, and logs the changes; feed.Options.AlertsLogged keeps the feed from logging them too, unless the
// transaction fails.
func FeedAuditWithAlerts(log *audit.Log, now func() time.Time, al *alerts.Alerts) feed.Auditor {
	return feedAudit{log: log, now: now, alerts: al}
}

type feedAudit struct {
	log    *audit.Log
	now    func() time.Time
	alerts *alerts.Alerts
}

func (a feedAudit) Marked(ctx context.Context, ag *store.Agreed, m store.QuarantineMark) error {
	_, err := a.log.Append(ctx, ag.AuditLog(), audit.Event{Time: m.MarkedAt, Kind: audit.MalwareMark,
		Actor: audit.System, Package: m.Package, Version: m.Version, Code: string(policy.CodeMalware),
		Notes: []audit.Note{{Name: "type", Value: m.Type}, {Name: "report", Value: m.Report},
			{Name: "sha256", Value: hex.EncodeToString(m.SHA256[:])}}})
	return err
}

// Updated writes the entries of one update in the transaction of ag: the first with the counts, the error, and the
// ids that fit after them, and one more for each further part of the ids.
func (a feedAudit) Updated(ctx context.Context, ag *store.Agreed, r feed.Result) error {
	first := updateNotes(r)
	next := []audit.Note{{Name: "type", Value: r.Type}, {Name: "ecosystem", Value: r.Ecosystem}}
	parts := packIDs([]idNote{{"removed_records", r.Removed}, {"unreadable_records", r.Unreadable}},
		audit.MaxDetails-notesSize(first)-partReserve, audit.MaxDetails-notesSize(next)-partReserve)
	code := ""
	if r.Err != nil {
		code = string(policy.CodeFeedUnavailable)
	}
	now := a.now()
	var head audit.Entry
	for i, ids := range parts {
		notes := next
		if i == 0 {
			notes = first
		}
		if len(parts) > 1 {
			notes = append(slices.Clip(notes), audit.Note{Name: "part",
				Value: strconv.Itoa(i+1) + " of " + strconv.Itoa(len(parts))})
		}
		for _, n := range ids {
			notes = append(slices.Clip(notes), audit.Note{Name: n.name, Value: strings.Join(n.ids, " ")})
		}
		e, err := a.log.Append(ctx, ag.AuditLog(), audit.Event{Time: now, Kind: audit.FeedUpdate,
			Actor: audit.System, Code: code, Notes: notes})
		if err != nil {
			return err
		}
		if i == 0 {
			head = e
		}
	}
	if a.alerts == nil {
		return nil
	}
	return a.feedAlerts(ctx, ag, r, &head)
}

// feedAlerts raises and clears the alerts of the update r in the transaction of ag, linked to its first entry, and
// logs the changes.
func (a feedAudit) feedAlerts(ctx context.Context, ag *store.Agreed, r feed.Result, entry *audit.Entry) error {
	w, subject := ag.AuditLog(), alerts.Subject{Type: r.Type}
	var changes []alerts.Change
	add := func(c alerts.Change, err error) error {
		changes = append(changes, c)
		return err
	}
	var err error
	if r.Err != nil {
		err = add(a.alerts.RaiseIn(ctx, w, alerts.Event{Kind: "feed-update-failed", Subject: subject, Entry: entry}))
	} else {
		err = add(a.alerts.ClearIn(ctx, w, "feed-update-failed", subject))
	}
	if err == nil && r.Skipped > 0 {
		err = add(a.alerts.RaiseIn(ctx, w, alerts.Event{Kind: "feed-record-skipped", Subject: subject, Entry: entry}))
	}
	if err != nil {
		return err
	}
	if len(r.Unreadable) > 0 {
		err = add(a.alerts.RaiseIn(ctx, w, alerts.Event{Kind: "feed-record-unreadable", Subject: subject,
			Entry: entry}))
	} else if left, lerr := ag.HasUnreadableFeedRecord(ctx, r.Ecosystem); lerr != nil {
		err = lerr
	} else if !left {
		err = add(a.alerts.ClearIn(ctx, w, "feed-record-unreadable", subject))
	}
	if err != nil {
		return err
	}
	// The update commits after Updated returns. When the commit fails, the feed logs the alerts of the update
	// itself (feed.Options.AlertsLogged), and the next update raises them again.
	a.alerts.Log(changes...)
	return nil
}

// updateNotes returns the notes of the first entry of an update, without the ids.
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
		notes = append(notes, audit.Note{Name: "unreadable", Value: strconv.Itoa(n)})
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

// idNote is a note that names ids, joined by spaces.
type idNote struct {
	name string
	ids  []string
}

// packIDs puts the ids of lists, in their order, into the entries of an update, so that the notes of the ids take at
// most firstRoom bytes of JSON in the first entry and nextRoom in each other. It returns one entry at least, and
// puts one id in each entry after the first even when it does not fit, so the split ends; Append then refuses the
// entry.
func packIDs(lists []idNote, firstRoom, nextRoom int) [][]idNote {
	parts := [][]idNote{nil}
	used, room := 0, firstRoom
	for _, l := range lists {
		for i, id := range l.ids {
			b, _ := json.Marshal(id) // a string always encodes
			size := len(b) - 2 + 1   // the text without the quotes, and a space before the next id
			last := len(parts) - 1
			// A new note costs its name and its JSON: at the first id of a list and in a new entry.
			opened := i > 0 && len(parts[last]) > 0
			cost := size
			if !opened {
				cost += noteOverhead + len(l.name)
			}
			if used+cost > room && (len(parts[last]) > 0 || last == 0) {
				parts = append(parts, nil)
				last++
				used, room, opened, cost = 0, nextRoom, false, size+noteOverhead+len(l.name)
			}
			if !opened {
				parts[last] = append(parts[last], idNote{name: l.name})
			}
			n := &parts[last][len(parts[last])-1]
			n.ids = append(n.ids, id)
			used += cost
		}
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

// FeedReports returns what the feed says about the version of pkg on the mirror, with the ids of its reports. A
// feed that cannot name ids answers the status alone.
func (c *Core) FeedReports(ctx context.Context, mirror, pkg, version string) (policy.Feed, []string, error) {
	m := c.state.Load().mirrors[mirror]
	if m == nil {
		return policy.Feed{}, nil, ErrNoMirror
	}
	if r, ok := c.feed.(feedReporter); ok {
		return r.reports(ctx, m.typ, pkg, version)
	}
	f, err := c.feed.Lookup(ctx, m.typ, pkg, version)
	return f, nil, err
}

// feedReporter is a Feed that names the records of a version; feedLink is one.
type feedReporter interface {
	reports(ctx context.Context, typ, pkg, version string) (policy.Feed, []string, error)
}

func (l feedLink) reports(ctx context.Context, typ, pkg, version string) (policy.Feed, []string, error) {
	a, err := l.f.Lookup(ctx, typ, pkg, version)
	if err != nil {
		return policy.Feed{}, nil, err
	}
	return feedStatus(a), a.Reports, nil
}
