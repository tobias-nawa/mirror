// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"
)

// Finding is the result of the scrub for one entry under blobs/ or quarantine/.
type Finding struct {
	Area   Area
	Digest Digest // the digest of the name; zero for a stray entry
	Found  Digest // the digest of the content; zero when the file could not be read
	Size   int64
	// Stray names an entry whose name or type the layout does not define, relative to the area folder. The scrub
	// reads and changes nothing for it.
	Stray string
	// Quarantined is true when a blob with a mismatch was moved to quarantine under Found.
	Quarantined bool
	// Err is a read error, or the error of the move to quarantine.
	Err error
}

// OK reports whether the entry is a file whose content matched its name.
func (f Finding) OK() bool {
	return f.Stray == "" && f.Err == nil && !f.Found.IsZero() && f.Found == f.Digest
}

// Position is a place in the order of a scrub pass: an area, and the name of the last file read there. A zero
// After means the start of the area; the zero Position is the start of the pass.
type Position struct {
	Area  Area
	After Digest
}

// ScrubOptions are the limits of one scrub pass.
type ScrubOptions struct {
	// Rate is the most bytes per second the pass reads, at least 1 (cache.scrub_rate).
	Rate int64
	// From resumes a pass after a restart: the areas before From.Area are skipped, and in From.Area every entry
	// whose name sorts at or before From.After. A file that was stored behind the position since then is read in the
	// next pass; it was checked when it was written.
	From Position
	// Visit is called once per entry, in name order, blobs first. The caller records the result, removes a blob
	// without a database entry, and raises the alert for a mismatch. An error from Visit stops the pass.
	Visit func(Finding) error
}

// Scrub reads every file under blobs/ and quarantine/ once and compares its sha256 with its name. A blob with a
// mismatch moves to quarantine, as on a read. The pass stops when ctx ends; the caller resumes with its own record of
// progress. Order by last check and the pass interval are the caller's (docs/concepts/09-storage-and-cache.md).
func (s *Store) Scrub(ctx context.Context, opts ScrubOptions) error {
	if opts.Rate <= 0 {
		return fmt.Errorf("scrub rate %d: must be at least 1 byte per second", opts.Rate)
	}
	if opts.Visit == nil {
		return errors.New("scrub needs a Visit function")
	}
	if opts.From.Area != 0 && opts.From.Area != AreaBlobs && opts.From.Area != AreaQuarantine {
		return fmt.Errorf("scrub position in %s: no such area", opts.From.Area)
	}
	lim := &limiter{rate: opts.Rate, start: time.Now()}
	for _, a := range []Area{AreaBlobs, AreaQuarantine} {
		if a < opts.From.Area {
			continue
		}
		after := ""
		if a == opts.From.Area {
			after = opts.From.After.String()
		}
		if err := s.scrubArea(ctx, a, after, lim, opts.Visit); err != nil {
			return err
		}
	}
	return nil
}

// scrubArea reads the files of one area whose names sort after after; an empty after reads all of them.
func (s *Store) scrubArea(ctx context.Context, a Area, after string, lim *limiter, visit func(Finding) error) error {
	ar, err := s.area(a)
	if err != nil {
		return err
	}
	// A folder removed while the store is open still lists as empty through its open handle on some systems
	// (macOS), and the pass would report nothing. Its path through the main root must still lead to it.
	base := dirBlobs
	if a == AreaQuarantine {
		base = dirQuarantine
	}
	if err := s.rootDirIs(base, ar); err != nil {
		return err
	}
	shards, err := readDir(ar, ".")
	if err != nil {
		return err
	}
	for _, sh := range shards {
		if after != "" && sh.Name() < after[:2] {
			continue
		}
		if !sh.IsDir() || !isShardName(sh.Name()) {
			if err := visit(Finding{Area: a, Stray: sh.Name()}); err != nil {
				return err
			}
			continue
		}
		if err := s.scrubShard(ctx, a, sh.Name(), after, lim, visit); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) scrubShard(ctx context.Context, a Area, shard, after string, lim *limiter,
	visit func(Finding) error) error {
	ar, err := s.area(a)
	if err != nil {
		return err
	}
	entries, err := readDir(ar, shard)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.Name() <= after {
			continue
		}
		d, err := ParseDigest(e.Name())
		if err != nil || !e.Type().IsRegular() || d.String()[:2] != shard {
			if err := visit(Finding{Area: a, Stray: filepath.Join(shard, e.Name())}); err != nil {
				return err
			}
			continue
		}
		f, ok, err := s.scrubFile(ctx, a, d, lim)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := visit(f); err != nil {
			return err
		}
	}
	return nil
}

// scrubFile hashes one file. ok is false for a file that was removed or replaced since the folder was listed,
// such as an evicted blob. The returned error is only the end of ctx; other errors go into the Finding.
func (s *Store) scrubFile(ctx context.Context, a Area, d Digest, lim *limiter) (Finding, bool, error) {
	out := Finding{Area: a, Digest: d}
	h, err := s.hashOpen(ctx, a, d, lim)
	if ctxErr := ctx.Err(); ctxErr != nil {
		if h != nil {
			_ = h.f.Close()
		}
		return out, false, ctxErr
	}
	if errors.Is(err, fs.ErrNotExist) {
		return out, false, nil
	}
	if err != nil {
		out.Err = err
		return out, true, nil
	}
	defer func() { _ = h.f.Close() }()
	out.Found, out.Size = h.found, h.n
	if h.found == d {
		return out, true, nil
	}
	err = s.mismatch(a, d, h)
	if errors.Is(err, errReplaced) {
		return out, false, nil
	}
	var me *MismatchError
	if errors.As(err, &me) {
		out.Quarantined, out.Err = me.Quarantined, me.MoveErr
	}
	return out, true, nil
}

// isShardName reports whether name is two lowercase hex characters.
func isShardName(name string) bool {
	if len(name) != 2 {
		return false
	}
	for i := range 2 {
		c := name[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// limiter keeps the average read rate of a pass at or below rate bytes per second. It sleeps after a read until
// the bytes read so far match the time passed.
type limiter struct {
	rate  int64
	start time.Time
	total int64
}

func (l *limiter) wait(ctx context.Context, n int) error {
	l.total += int64(n)
	due := l.start.Add(time.Duration(float64(l.total) / float64(l.rate) * float64(time.Second)))
	d := time.Until(due)
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
