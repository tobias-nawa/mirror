// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// DetailUnreadable is Answer.Detail when a record that names the package did not parse.
const DetailUnreadable = "record unreadable"

var errUnreadable = errors.New("feed: the record did not parse")

// build turns the bytes of record id into the record to store. listed is the time the list of the export gives for
// it, or the zero time. A record that does not parse is kept when unreadableRecord can name its packages: every
// version of them is then blocked, and an alert goes to the log. Otherwise it is an error, and the package type
// stays without a complete read.
func (f *Feed) build(typ, id string, data []byte, listed time.Time) (built, error) {
	dir := directories[typ]
	r, err := ParseRecord(data)
	if err != nil {
		rec, ok := unreadableRecord(typ, id, data, listed)
		if !ok {
			return built{}, fmt.Errorf("%w (in %s)", err, dir)
		}
		// The log names no id and no error text: both come from the export. The feed.update audit log entry lists
		// the ids.
		f.opts.Logger.Warn("alert: a record of the malware feed does not parse; mirror blocks every version of the "+
			"packages it names", "alert", "feed-record-unreadable", "ecosystem", dir)
		return built{rec: rec, unreadable: true}, nil
	}
	if r.ID != id {
		return built{}, fmt.Errorf("feed: record %s of %s holds the record %s", id, dir, r.ID)
	}
	rec := store.FeedRecord{Ecosystem: dir, ID: r.ID, Modified: r.Modified, Withdrawn: r.Withdrawn}
	// The withdrawn time is kept with the entries, so Malware is asked for every entry at the zero time.
	for _, e := range r.Malware(time.Time{}) {
		if e.Type == typ {
			rec.Entries = append(rec.Entries, store.FeedEntry{Type: typ, Name: nameKey(typ, e.Name),
				Data: encodeEntry(e, false)})
		}
	}
	return built{rec: rec}, nil
}

// unreadableRecord reads only the id, the modified time, and the package names of a record that ParseRecord
// refused, with the lenient rules of encoding/json. It keeps every package of typ, or without an ecosystem, whose
// name is a valid name. The record must be a JSON object, must not name another id, and needs a time: listed, or
// else its own. It returns false when that fails or no package is left.
func unreadableRecord(typ, id string, data []byte, listed time.Time) (store.FeedRecord, bool) {
	var raw struct {
		ID       json.RawMessage   `json:"id"`
		Modified json.RawMessage   `json:"modified"`
		Affected []json.RawMessage `json:"affected"`
	}
	if json.Unmarshal(data, &raw) != nil {
		return store.FeedRecord{}, false
	}
	var s string
	if json.Unmarshal(raw.ID, &s) == nil && s != id {
		return store.FeedRecord{}, false
	}
	modified := listed
	if modified.IsZero() && json.Unmarshal(raw.Modified, &s) == nil {
		modified, _ = parseTime(s)
	}
	rec := store.FeedRecord{Ecosystem: directories[typ], ID: id, Modified: modified}
	seen := map[string]bool{}
	for _, a := range raw.Affected {
		var el struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
		}
		if json.Unmarshal(a, &el) != nil || checkText(el.Package.Name, maxNameLen) != nil {
			continue
		}
		if t, ok := PackageType(el.Package.Ecosystem); el.Package.Ecosystem != "" && (!ok || t != typ) {
			continue
		}
		key := nameKey(typ, el.Package.Name)
		if !seen[key] {
			seen[key] = true
			rec.Entries = append(rec.Entries, store.FeedEntry{Type: typ, Name: key,
				Data: encodeEntry(Entry{Err: errUnreadable}, true)})
		}
	}
	return rec, !modified.IsZero() && len(rec.Entries) > 0
}

// writer stores records in batches of batchSize and counts them in res. After a failed write it stores nothing.
type writer struct {
	f      *Feed
	ctx    context.Context
	res    *Result
	batch  []built
	failed error
}

func (f *Feed) newWriter(ctx context.Context, res *Result) *writer {
	return &writer{f: f, ctx: ctx, res: res}
}

func (w *writer) add(b built) {
	if w.failed != nil {
		return
	}
	w.batch = append(w.batch, b)
	if len(w.batch) == batchSize {
		_ = w.flush()
	}
}

// flush stores the batch and returns the first error of any write.
func (w *writer) flush() error {
	if w.failed != nil || len(w.batch) == 0 {
		return w.failed
	}
	recs := make([]store.FeedRecord, len(w.batch))
	for i, b := range w.batch {
		recs[i] = b.rec
	}
	if err := w.f.opts.Store.PutFeedRecords(w.ctx, recs); err != nil {
		w.failed = fmt.Errorf("feed: %w", err)
		return w.failed
	}
	w.res.Stored += len(recs)
	for _, b := range w.batch {
		if b.unreadable {
			w.res.Unreadable = append(w.res.Unreadable, b.rec.ID)
		}
	}
	w.batch = w.batch[:0]
	return nil
}
