// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

// removeBound is the most stored records one list may leave out: one percent of the stored records, rounded up,
// and at most MaxChanged. A MAL record is rarely removed from the export: a record that no longer holds is
// withdrawn, and stays.
func (f *Feed) removeBound(stored int) int {
	return min(f.opts.MaxChanged, (stored+99)/100)
}

// removeGone removes the stored records of ids, which the list no longer names, whose file the export answers with
// 404. A record whose file is still there stays. Any other answer stops the update.
func (f *Feed) removeGone(ctx context.Context, res *Result, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	gone := make([]bool, len(ids))
	fctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(f.opts.Workers, len(ids)) {
		wg.Go(func() {
			for i := range next {
				ok, err := f.recordGone(fctx, res.Ecosystem, ids[i])
				if err != nil {
					cancel(err)
					return
				}
				gone[i] = ok
			}
		})
	}
send:
	for i := range ids {
		select {
		case next <- i:
		case <-fctx.Done():
			break send
		}
	}
	close(next)
	wg.Wait()
	if err := context.Cause(fctx); err != nil {
		return fmt.Errorf("feed: the update of %s stopped: %w", res.Ecosystem, err)
	}
	var remove []string
	for i, id := range ids {
		if gone[i] {
			remove = append(remove, id)
		}
	}
	if err := f.opts.Store.DeleteFeedRecords(ctx, res.Ecosystem, remove); err != nil {
		return fmt.Errorf("feed: %w", err)
	}
	res.Removed = len(remove)
	return nil
}

// recordGone reports whether the export answers the record id of dir with 404.
func (f *Feed) recordGone(ctx context.Context, dir, id string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, recordTimeout)
	defer cancel()
	resp, err := f.get(ctx, dir, id+".json", "")
	if err != nil {
		return false, fmt.Errorf("feed: record %s of %s: %w", id, dir, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxRecordSize))
	switch resp.StatusCode {
	case http.StatusNotFound:
		return true, nil
	case http.StatusOK:
		return false, nil
	}
	return false, fmt.Errorf("feed: record %s of %s: the export answered with status %d", id, dir, resp.StatusCode)
}

// tokenPrefixes start every token of mirror, as in internal/audit, which refuses text that holds one: the audit log
// entry of an update that names such an id would be refused. A real MAL id has the form MAL-<year>-<number>
// (https://github.com/ossf/malicious-packages), so such an id is no real record.
var tokenPrefixes = []string{"mirror_pull_", "mirror_api_"}

// skipTokenLike reports whether id holds a token prefix of mirror, in any case. It counts the id in res and logs
// an alert without the id.
func (f *Feed) skipTokenLike(res *Result, id string) bool {
	lower := strings.ToLower(id)
	for _, p := range tokenPrefixes {
		if strings.Contains(lower, p) {
			res.Skipped++
			f.opts.Logger.Warn("alert: the malware feed names a record id in the form of a token of mirror; the "+
				"record is left out", "alert", "feed-record-skipped", "ecosystem", res.Ecosystem)
			return true
		}
	}
	return false
}
