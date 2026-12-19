// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// quarantine marks every cached file whose version a stored entry reports or cannot rule out, at the time at, and
// returns the number of new marks. An entry of a record in removed, which the update removes, marks nothing. Each
// new mark and its audit log entry commit together.
func (f *Feed) quarantine(ctx context.Context, typ string, at time.Time, removed []string) (int, error) {
	cands, err := f.opts.Store.FeedCandidates(ctx, typ)
	if err != nil {
		return 0, fmt.Errorf("feed: %w", err)
	}
	var marks []store.QuarantineMark
	for _, c := range cands {
		if (!c.Withdrawn.IsZero() && !at.Before(c.Withdrawn)) || slices.Contains(removed, c.ID) {
			continue
		}
		e, _, err := decodeEntry(typ, c.FeedMatch)
		if err != nil {
			return 0, err
		}
		if e.Check(c.Version) == NotReported {
			continue
		}
		marks = append(marks, store.QuarantineMark{SHA256: c.SHA256, Type: typ, Package: c.Package,
			Version: c.Version, Report: c.ID, MarkedAt: at})
	}
	if len(marks) == 0 {
		return 0, nil
	}
	added := 0
	err = f.opts.Store.WriteAgreed(ctx, func(a *store.Agreed) error {
		added = 0
		for _, m := range marks {
			ok, err := a.PutQuarantineMark(ctx, m)
			if err != nil {
				return err
			}
			if ok {
				added++
				if err := f.opts.Audit.Marked(ctx, a, m); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("feed: mark the reported files of %s: %w", typ, err)
	}
	return added, nil
}
