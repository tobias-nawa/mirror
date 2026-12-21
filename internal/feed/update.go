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

// recordTimeout bounds the fetch of one record of at most MaxRecordSize bytes.
const recordTimeout = time.Minute

var errTooLarge = errors.New("the response is larger than its limit")

// updateType updates one package type, checks the cached files against the stored entries, and writes the audit
// log entry, in one transaction with the removal of the records that are gone. The read time moves only when all
// three succeeded.
func (f *Feed) updateType(ctx context.Context, typ string) error {
	res := Result{Type: typ, Ecosystem: directories[typ], Start: f.opts.Now()}
	modified, err := f.refresh(ctx, &res)
	marked, markErr := f.quarantine(ctx, typ, res.Start, res.Removed)
	res.Marked = marked
	res.Err = errors.Join(err, markErr)
	if res.Err != nil {
		res.Removed = nil
	}
	err = res.Err
	auditErr := f.opts.Store.WriteAgreed(ctx, func(a *store.Agreed) error {
		if err := a.DeleteFeedRecords(ctx, res.Ecosystem, res.Removed); err != nil {
			return err
		}
		return f.opts.Audit.Updated(ctx, a, res)
	})
	if auditErr != nil {
		err = errors.Join(err, fmt.Errorf("feed: %w: %s: %w", errNotStored, res.Ecosystem, auditErr))
		f.unstoredAlerts(res)
	}
	if err != nil {
		return err
	}
	if err := f.opts.Store.PutFeedSource(ctx, store.FeedSource{Ecosystem: res.Ecosystem, ReadAt: res.Start,
		ListModified: modified}); err != nil {
		return fmt.Errorf("feed: %w", err)
	}
	f.setReadAt(typ, res.Start)
	return nil
}

// refresh reads the list of the directory of res.Type and brings the stored records to it. The first update, and
// an update that finds more than MaxChanged changed records, first stores the records of the archive of the
// directory; the records the archive lacks or has in an older state are then fetched one by one, like the changed
// records of an increment. Records stored before a failure stay: each one is a newer state of its record. It
// returns the Last-Modified time of the list.
func (f *Feed) refresh(ctx context.Context, res *Result) (string, error) {
	dir := res.Ecosystem
	src, err := f.opts.Store.FeedSource(ctx, dir)
	first := errors.Is(err, store.ErrNotFound)
	if err != nil && !first {
		return "", fmt.Errorf("feed: %w", err)
	}
	list, modified, err := f.fetchList(ctx, res, src.ListModified)
	if err != nil || list == nil {
		return modified, err
	}
	changed, gone, err := f.compare(ctx, dir, list)
	if err != nil {
		return "", err
	}
	if first || len(changed) > f.tuned().maxChanged {
		res.Archive = true
		if err := f.loadArchive(ctx, res, list); err != nil {
			return "", err
		}
		if changed, gone, err = f.compare(ctx, dir, list); err != nil {
			return "", err
		}
		if len(changed) > f.tuned().maxChanged {
			return "", fmt.Errorf("feed: the archive of %s lacks %d records of its list", dir, len(changed))
		}
	}
	if err := f.fetchRecords(ctx, res, changed); err != nil {
		return "", err
	}
	if err := f.removeGone(ctx, res, gone); err != nil {
		return "", err
	}
	return modified, nil
}

// compare returns the lines of list whose time differs from the stored record, and the stored records that list
// does not name. A list that would remove more records than removeBound allows is an error: an export that is
// still being written, or cut short, must not remove what it lacks.
func (f *Feed) compare(ctx context.Context, dir string, list []ModifiedID) ([]ModifiedID, []string, error) {
	stored, err := f.opts.Store.FeedRecordTimes(ctx, dir)
	if err != nil {
		return nil, nil, fmt.Errorf("feed: %w", err)
	}
	if len(list) == 0 && len(stored) > 0 {
		return nil, nil, fmt.Errorf("feed: the list of %s names no MAL record, and %d are stored", dir, len(stored))
	}
	named := make(map[string]bool, len(list))
	var changed []ModifiedID
	for _, m := range list {
		named[m.ID] = true
		if t, ok := stored[m.ID]; !ok || !t.Equal(m.Modified) {
			changed = append(changed, m)
		}
	}
	var gone []string
	for id := range stored {
		if !named[id] {
			gone = append(gone, id)
		}
	}
	slices.Sort(gone)
	if limit := f.removeBound(len(stored)); len(gone) > limit {
		return nil, nil, fmt.Errorf("feed: the list of %s leaves out %d stored records, the limit is %d", dir,
			len(gone), limit)
	}
	return changed, gone, nil
}

// fetchList reads the modified_id.csv list of the directory of res and returns its MAL lines, one per id, and the
// Last-Modified time to send next time. With since set, a 304 answer returns no list and since. An id in the form
// of a token of mirror is left out (tokenLike).
func (f *Feed) fetchList(ctx context.Context, res *Result, since string) ([]ModifiedID, string, error) {
	dir := res.Ecosystem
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
		if !strings.HasPrefix(m.ID, malPrefix) || seen[m.ID] {
			continue
		}
		seen[m.ID] = true
		if f.skipTokenLike(res, m.ID) {
			continue
		}
		list = append(list, m)
	}
	modified := ""
	if t, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil {
		modified = t.UTC().Format(http.TimeFormat)
	}
	return list, modified, nil
}

// built is a record ready to store, and whether it did not parse.
type built struct {
	rec        store.FeedRecord
	unreadable bool
}

// fetchRecords fetches the records of ids with Workers requests at once and stores them in batches. The first
// error stops the fetch; the records fetched before it are stored.
func (f *Feed) fetchRecords(ctx context.Context, res *Result, ids []ModifiedID) error {
	if len(ids) == 0 {
		return nil
	}
	// The writes use a context without the cancel of the fetch, so the records fetched before an error or the
	// time limit are kept.
	writeCtx := context.WithoutCancel(ctx)
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	jobs := make(chan ModifiedID)
	out := make(chan built)
	var wg sync.WaitGroup
	for range min(f.opts.Workers, len(ids)) {
		wg.Go(func() {
			for m := range jobs {
				b, err := f.fetchRecord(ctx, res.Type, m)
				if err != nil {
					cancel(err)
					return
				}
				select {
				case out <- b:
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
	if err := f.storeRecords(writeCtx, res, out); err != nil {
		cancel(err)
	}
	if err := context.Cause(ctx); err != nil {
		return fmt.Errorf("feed: the update of %s stopped: %w", res.Ecosystem, err)
	}
	return nil
}

// storeRecords stores what arrives on out in batches until out is closed. After a failed write it only drains out.
func (f *Feed) storeRecords(ctx context.Context, res *Result, out <-chan built) error {
	w := f.newWriter(ctx, res)
	for b := range out {
		w.add(b)
	}
	return w.flush()
}

// fetchRecord fetches and builds one record. It must not be older than the list says.
func (f *Feed) fetchRecord(ctx context.Context, typ string, m ModifiedID) (built, error) {
	dir := directories[typ]
	ctx, cancel := context.WithTimeout(ctx, recordTimeout)
	defer cancel()
	resp, err := f.get(ctx, dir, m.ID+".json", "")
	if err != nil {
		return built{}, fmt.Errorf("feed: record %s of %s: %w", m.ID, dir, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return built{}, fmt.Errorf("feed: record %s of %s: the export answered with status %d", m.ID, dir,
			resp.StatusCode)
	}
	data, err := io.ReadAll(&capReader{r: resp.Body, left: MaxRecordSize})
	if err != nil {
		return built{}, fmt.Errorf("feed: record %s of %s: %w", m.ID, dir, err)
	}
	b, err := f.build(typ, m.ID, data, m.Modified)
	if err == nil && b.rec.Modified.Before(m.Modified) {
		err = fmt.Errorf("feed: record %s of %s is older than its list says; the export is still being written",
			m.ID, dir)
	}
	return b, err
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
	return f.tuned().client.Do(req)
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
