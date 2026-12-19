// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// maxListSize is the largest modified_id.csv list the feed reads. The npm list, the largest, had 8,907,317 bytes
// on 2026-12-19.
const maxListSize = 64 << 20

// batchSize is the number of records stored in one transaction. One transaction per record would make a first
// update of npm commit 226,000 times.
const batchSize = 256

var errTooLarge = errors.New("the response is larger than its limit")

// updateType reads the feed data of one package type: the list of its directory, every MAL record whose time in
// the list differs from the stored one, and then the removal of the records the list no longer names. The read
// time moves only when every step succeeded. Records fetched before a failure stay: each one is a newer state of
// its record. Cached files are checked against the stored entries in every case.
func (f *Feed) updateType(ctx context.Context, typ string) error {
	dir := directories[typ]
	start := f.opts.Now()
	src, err := f.opts.Store.FeedSource(ctx, dir)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("feed: %w", err)
	}
	list, modified, err := f.fetchList(ctx, dir, src.ListModified)
	if err != nil {
		return err
	}
	var updateErr error
	if list != nil {
		updateErr = f.applyList(ctx, typ, list)
	}
	if err := f.quarantine(ctx, typ, start); err != nil {
		return errors.Join(updateErr, err)
	}
	if updateErr != nil {
		return updateErr
	}
	if err := f.opts.Store.PutFeedSource(ctx, store.FeedSource{Ecosystem: dir, ReadAt: start,
		ListModified: modified}); err != nil {
		return fmt.Errorf("feed: %w", err)
	}
	f.setReadAt(typ, start)
	return nil
}

// applyList fetches the records of list that changed and removes the stored records that list does not name.
func (f *Feed) applyList(ctx context.Context, typ string, list []ModifiedID) error {
	dir := directories[typ]
	stored, err := f.opts.Store.FeedRecordTimes(ctx, dir)
	if err != nil {
		return fmt.Errorf("feed: %w", err)
	}
	named := make(map[string]bool, len(list))
	var changed []ModifiedID
	for _, m := range list {
		named[m.ID] = true
		if t, ok := stored[m.ID]; !ok || !t.Equal(m.Modified) {
			changed = append(changed, m)
		}
	}
	if err := f.fetchRecords(ctx, typ, changed); err != nil {
		return err
	}
	var gone []string
	for id := range stored {
		if !named[id] {
			gone = append(gone, id)
		}
	}
	slices.Sort(gone)
	if err := f.opts.Store.DeleteFeedRecords(ctx, dir, gone); err != nil {
		return fmt.Errorf("feed: %w", err)
	}
	return nil
}

// fetchList reads the modified_id.csv list of dir and returns its MAL lines, one per id, and the Last-Modified time
// to send next time. With since set, a 304 answer returns no list and since.
func (f *Feed) fetchList(ctx context.Context, dir, since string) ([]ModifiedID, string, error) {
	resp, err := f.get(ctx, dir, "modified_id.csv", since)
	if err != nil {
		return nil, "", fmt.Errorf("feed: the list of %s: %w", dir, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && since != "" {
		return nil, since, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("feed: the list of %s: the export answered with status %d", dir, resp.StatusCode)
	}
	all, err := ReadModifiedIDs(&capReader{r: resp.Body, left: maxListSize}, time.Time{})
	if err != nil {
		return nil, "", fmt.Errorf("%w (the list of %s)", err, dir)
	}
	seen := map[string]bool{}
	list := []ModifiedID{}
	for _, m := range all {
		// The list is newest first, so the first line of an id holds its current time.
		if strings.HasPrefix(m.ID, malPrefix) && !seen[m.ID] {
			seen[m.ID] = true
			list = append(list, m)
		}
	}
	modified := ""
	if t, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil {
		modified = t.UTC().Format(http.TimeFormat)
	}
	return list, modified, nil
}

// fetchRecords fetches the records of ids with Workers requests at once and stores them in batches. The first
// error stops the fetch; the records fetched before it are stored.
func (f *Feed) fetchRecords(ctx context.Context, typ string, ids []ModifiedID) error {
	if len(ids) == 0 {
		return nil
	}
	// The writes use a context without the cancel of the fetch, so the records fetched before an error or the
	// time limit are kept.
	writeCtx := context.WithoutCancel(ctx)
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	jobs := make(chan ModifiedID)
	out := make(chan store.FeedRecord)
	var wg sync.WaitGroup
	for range min(f.opts.Workers, len(ids)) {
		wg.Go(func() {
			for m := range jobs {
				rec, err := f.fetchRecord(ctx, typ, m)
				if err != nil {
					cancel(err)
					return
				}
				select {
				case out <- rec:
				case <-ctx.Done():
					return
				}
			}
		})
	}
	go func() {
		defer close(jobs)
		for _, m := range ids {
			select {
			case jobs <- m:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(out)
	}()
	if err := f.storeRecords(writeCtx, out); err != nil {
		cancel(err)
	}
	if err := context.Cause(ctx); err != nil {
		return fmt.Errorf("feed: the update of %s stopped: %w", directories[typ], err)
	}
	return nil
}

// storeRecords stores what arrives on out in batches until out is closed. After a failed write it only drains out.
func (f *Feed) storeRecords(ctx context.Context, out <-chan store.FeedRecord) error {
	batch := make([]store.FeedRecord, 0, batchSize)
	var err error
	for rec := range out {
		if err != nil {
			continue
		}
		batch = append(batch, rec)
		if len(batch) == batchSize {
			err = f.opts.Store.PutFeedRecords(ctx, batch)
			batch = batch[:0]
		}
	}
	if err == nil && len(batch) > 0 {
		err = f.opts.Store.PutFeedRecords(ctx, batch)
	}
	return err
}

// fetchRecord fetches and parses one record. A record that does not parse, that holds another id, or that is older
// than the list says is an error: the list may name a package that the stored data then misses.
func (f *Feed) fetchRecord(ctx context.Context, typ string, m ModifiedID) (store.FeedRecord, error) {
	dir := directories[typ]
	resp, err := f.get(ctx, dir, m.ID+".json", "")
	if err != nil {
		return store.FeedRecord{}, fmt.Errorf("feed: record %s of %s: %w", m.ID, dir, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return store.FeedRecord{}, fmt.Errorf("feed: record %s of %s: the export answered with status %d", m.ID,
			dir, resp.StatusCode)
	}
	data, err := io.ReadAll(&capReader{r: resp.Body, left: MaxRecordSize})
	if err != nil {
		return store.FeedRecord{}, fmt.Errorf("feed: record %s of %s: %w", m.ID, dir, err)
	}
	r, err := ParseRecord(data)
	switch {
	case err != nil:
		return store.FeedRecord{}, fmt.Errorf("%w (in %s)", err, dir)
	case r.ID != m.ID:
		return store.FeedRecord{}, fmt.Errorf("feed: record %s of %s holds the record %s", m.ID, dir, r.ID)
	case r.Modified.Before(m.Modified):
		return store.FeedRecord{}, fmt.Errorf("feed: record %s of %s is older than its list says; the export is "+
			"still being written", m.ID, dir)
	}
	rec := store.FeedRecord{Ecosystem: dir, ID: r.ID, Modified: r.Modified, Withdrawn: r.Withdrawn}
	// The withdrawn time is kept with the entries, so Malware is asked for every entry at the zero time.
	for _, e := range r.Malware(time.Time{}) {
		if e.Type == typ {
			rec.Entries = append(rec.Entries, store.FeedEntry{Type: typ, Name: nameKey(typ, e.Name),
				Data: encodeEntry(e)})
		}
	}
	return rec, nil
}

// get sends a GET request for the file name in the directory dir of the export. dir and name are checked: dir
// comes from directories, and name is an id in the character set of the OSV schema or a fixed name.
func (f *Feed) get(ctx context.Context, dir, name, since string) (*http.Response, error) {
	u := f.opts.BaseURL + "/" + url.PathEscape(dir) + "/" + url.PathEscape(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if since != "" {
		req.Header.Set("If-Modified-Since", since)
	}
	return f.opts.Client.Do(req)
}

// quarantine marks every cached file whose version a stored entry reports or cannot rule out, at the time at.
func (f *Feed) quarantine(ctx context.Context, typ string, at time.Time) error {
	cands, err := f.opts.Store.FeedCandidates(ctx, typ)
	if err != nil {
		return fmt.Errorf("feed: %w", err)
	}
	var marks []store.QuarantineMark
	for _, c := range cands {
		if !c.Withdrawn.IsZero() && !at.Before(c.Withdrawn) {
			continue
		}
		e, err := decodeEntry(typ, c.FeedMatch)
		if err != nil {
			return err
		}
		if e.Check(c.Version) == NotReported {
			continue
		}
		marks = append(marks, store.QuarantineMark{SHA256: c.SHA256, Type: typ, Package: c.Package,
			Version: c.Version, Report: c.ID, MarkedAt: at})
	}
	if len(marks) == 0 {
		return nil
	}
	err = f.opts.Store.WriteAgreed(ctx, func(a *store.Agreed) error {
		for _, m := range marks {
			added, err := a.PutQuarantineMark(ctx, m)
			if err != nil {
				return err
			}
			if added {
				if err := f.opts.Marked(ctx, a, m); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("feed: mark the reported files of %s: %w", typ, err)
	}
	return nil
}

// capReader returns errTooLarge once more than left bytes were read.
type capReader struct {
	r    io.Reader
	left int64
}

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return n, errTooLarge
	}
	return n, err
}
