// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"fmt"
	"time"
)

// Unavailable is the answer of Lookup when nothing reports the version and the feed data of the package type is
// missing, older than the maximum feed age, or from the future. The policy blocks it with feed-unavailable.
const Unavailable Status = 0

// Answer is what the feed data says about one version.
type Answer struct {
	// Status is Reported, NotEvaluated, NotReported, or Unavailable. A version that an entry reports or cannot rule
	// out has that status whatever the age of the data: old data still names malware.
	Status Status
	// ReadAt is the start of the last complete update of the package type, or the zero time.
	ReadAt time.Time
	// Reports are the ids of the records that report the version or cannot rule it out.
	Reports []string
	// Detail is DetailUnreadable when one of them did not parse and blocks every version of the package.
	Detail string
}

// Lookup answers whether version of package pkg of type typ is reported. pkg is the name as the adapter of the type
// normalized it, version as the client asked for it. An error means the data cannot be read; the caller blocks
// with feed-unavailable.
//
// A package type without an OSV ecosystem (oci and the Linux distribution types) has no feed data to miss: Lookup
// answers NotReported with the current time, so check 3 passes for it, as example 17 of
// docs/concepts/04-policy-model.md has it.
func (f *Feed) Lookup(ctx context.Context, typ, pkg, version string) (Answer, error) {
	now := f.opts.Now()
	if _, ok := directories[typ]; !ok {
		return Answer{Status: NotReported, ReadAt: now}, nil
	}
	f.mu.RLock()
	ans := Answer{Status: NotReported, ReadAt: f.readAt[typ]}
	f.mu.RUnlock()
	matches, err := f.opts.Store.FeedEntries(ctx, typ, nameKey(typ, pkg), "*")
	if err != nil {
		return Answer{}, fmt.Errorf("feed: %w", err)
	}
	for _, m := range matches {
		if !m.Withdrawn.IsZero() && !now.Before(m.Withdrawn) {
			continue
		}
		e, unreadable, err := decodeEntry(typ, m)
		if err != nil {
			return Answer{}, err
		}
		if unreadable {
			ans.Detail = DetailUnreadable
		}
		switch e.Check(version) {
		case Reported:
			ans.Status = Reported
		case NotEvaluated:
			if ans.Status != Reported {
				ans.Status = NotEvaluated
			}
		default:
			continue
		}
		ans.Reports = append(ans.Reports, m.ID)
	}
	if ans.Status == NotReported && !f.fresh(ans.ReadAt, now) {
		ans.Status = Unavailable
	}
	return ans, nil
}

// fresh reports whether data read at readAt is current at now. The bounds are those of check 3 in internal/policy.
func (f *Feed) fresh(readAt, now time.Time) bool {
	age := now.Sub(readAt)
	return !readAt.IsZero() && age >= 0 && age <= f.tuned().maxAge
}
