// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package cache keeps the uses of the blobs of this node: which mirror uses which blob, and when it last served it
// (docs/concepts/09-storage-and-cache.md). Eviction reads them.
package cache

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// Step is the least change of the last serve of a use that is written again. A serve within Step of the time
// recorded for its use writes nothing, so a blob that is served often costs one write per Step and mirror. The
// shortest cache.max_unused is one day (docs/concepts/09-storage-and-cache.md), so the time eviction sees is at most
// 1/24 of it early.
const Step = time.Hour

// FlushInterval is how often Run writes the serves that wait. A crash loses at most the serves of one interval,
// which only makes their blobs candidates for eviction earlier (docs/concepts/09-storage-and-cache.md, "Read path").
const FlushInterval = time.Minute

// maxPending bounds the serves that wait for a write. A serve past it is dropped and counted, which only makes its
// blob a candidate for eviction earlier; at about 200 bytes each the map stays near 10 MB.
const maxPending = 50_000

// batchSize is the most serves one transaction writes, so a flush holds the turn of the writes only briefly.
const batchSize = 500

// Writer is the database part that Uses writes to: store.Store.
type Writer interface {
	RecordStoredBlob(ctx context.Context, b store.BlobServe) error
	RecordBlobServes(ctx context.Context, serves []store.BlobServe) error
}

// key names a use: a mirror and the sha256 of a blob in hex.
type key struct{ mirror, sum string }

// Uses records the uses of blobs. A store is written at once; a serve waits in memory and is written by Flush,
// unless its use was written or queued less than Step before.
type Uses struct {
	w   Writer
	now func() time.Time

	// writing is held by a flush and by a cleanup run, so no serve of a blob is written while eviction removes it.
	writing sync.Mutex
	mu      sync.Mutex
	// recorded is the last serve written or queued per use, within the last Step; older entries are dropped at each
	// flush, so the map holds only the uses served in the last Step.
	recorded map[key]time.Time
	pending  map[key]store.BlobServe
	dropped  int
}

// New returns Uses that write to w and read the time from now.
func New(w Writer, now func() time.Time) *Uses {
	return &Uses{w: w, now: now, recorded: map[key]time.Time{}, pending: map[key]store.BlobServe{}}
}

// Stored records that mirror stored the blob sum of size bytes and uses it, in one write at once (step 8 of the
// write path). The serve that follows within Step writes nothing.
func (u *Uses) Stored(ctx context.Context, mirror, sum string, size int64) error {
	b := store.BlobServe{Mirror: mirror, SHA256: sum, Size: size, At: u.now().UTC()}
	if err := u.w.RecordStoredBlob(ctx, b); err != nil {
		return fmt.Errorf("record a stored blob: %w", err)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	k := key{mirror, sum}
	if b.At.After(u.recorded[k]) {
		u.recorded[k] = b.At
	}
	return nil
}

// Served notes that mirror served the blob sum of size bytes now. It writes nothing; Flush does.
func (u *Uses) Served(mirror, sum string, size int64) {
	at := u.now().UTC()
	k := key{mirror, sum}
	u.mu.Lock()
	defer u.mu.Unlock()
	if last, ok := u.recorded[k]; ok && at.Sub(last) < Step {
		return
	}
	if _, ok := u.pending[k]; !ok && len(u.pending) >= maxPending {
		u.dropped++
		return
	}
	u.pending[k] = store.BlobServe{Mirror: mirror, SHA256: sum, Size: size, At: at}
	u.recorded[k] = at
}

// Flush writes the serves that wait, in batches. A batch that fails is queued again for the next flush; a serve
// that came in between keeps its later time. It returns the first error and the count of serves dropped since the
// last flush.
func (u *Uses) Flush(ctx context.Context) (dropped int, err error) {
	u.writing.Lock()
	defer u.writing.Unlock()
	return u.flush(ctx)
}

// flush is Flush; the caller holds writing.
func (u *Uses) flush(ctx context.Context) (dropped int, err error) {
	u.mu.Lock()
	batch := slices.Collect(maps.Values(u.pending))
	u.pending = map[key]store.BlobServe{}
	dropped, u.dropped = u.dropped, 0
	u.forgetOld()
	u.mu.Unlock()
	var errs []error
	for part := range slices.Chunk(batch, batchSize) {
		if werr := u.w.RecordBlobServes(ctx, part); werr != nil {
			errs = append(errs, werr)
			u.requeue(part)
		}
	}
	if len(errs) > 0 {
		return dropped, fmt.Errorf("record the serves of blobs: %w", errs[0])
	}
	return dropped, nil
}

// forgetOld drops the uses recorded more than Step ago: their next serve is written anyway. The caller holds mu.
func (u *Uses) forgetOld() {
	cut := u.now().Add(-Step)
	maps.DeleteFunc(u.recorded, func(_ key, at time.Time) bool { return at.Before(cut) })
}

// requeue puts serves whose write failed back, unless a later serve of the same use waits already or the queue is
// full.
func (u *Uses) requeue(part []store.BlobServe) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, b := range part {
		k := key{b.Mirror, b.SHA256}
		if _, ok := u.pending[k]; ok {
			continue
		}
		if len(u.pending) >= maxPending {
			u.dropped++
			continue
		}
		u.pending[k] = b
	}
}

// Run flushes every interval until ctx ends, then once more with Final, so the serves of the last interval are
// written before the database closes. onErr gets each failed flush and each count of dropped serves.
func (u *Uses) Run(ctx context.Context, interval time.Duration, onErr func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		var err error
		select {
		case <-ctx.Done():
			if err := u.Final(ctx); err != nil {
				onErr(err)
			}
			return
		case <-t.C:
			err = u.flushAll(ctx)
		}
		if err != nil {
			onErr(err)
		}
	}
}

// Final writes the serves that wait, with a time limit of its own, as the last flush before the database closes:
// ctx may have ended already.
func (u *Uses) Final(ctx context.Context) error {
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalFlush)
	defer cancel()
	return u.flushAll(last)
}

// flushAll flushes and turns a count of dropped serves into an error.
func (u *Uses) flushAll(ctx context.Context) error {
	dropped, err := u.Flush(ctx)
	if dropped > 0 {
		err = errors.Join(err, fmt.Errorf("%d serves of blobs were not recorded: too many waited", dropped))
	}
	return err
}

// finalFlush bounds Final: a write takes 20 to 30 ms (issue #24), and the last flush holds at most maxPending serves
// in batches of batchSize.
const finalFlush = 10 * time.Second

// forget drops the serves of the blob sum that wait and its recorded uses, once eviction removed its file, so a later
// flush does not record the blob again.
func (u *Uses) forget(sum string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	maps.DeleteFunc(u.pending, func(k key, _ store.BlobServe) bool { return k.sum == sum })
	maps.DeleteFunc(u.recorded, func(k key, _ time.Time) bool { return k.sum == sum })
}

// forgetEnds drops the serves that wait and the recorded serves of the uses that ended, so a serve of a blob that
// another mirror keeps records the use again, and a serve from before the eviction does not.
func (u *Uses) forgetEnds(ends []Eviction) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, ev := range ends {
		k := key{ev.Mirror, ev.SHA256}
		delete(u.pending, k)
		delete(u.recorded, k)
	}
}
