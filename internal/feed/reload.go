// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// Settings are the options of a Feed that a reload of the config file changes.
type Settings struct {
	// Client replaces the client of the export; nil keeps the one in use.
	Client Doer
	// Types are the package types of the configured mirrors.
	Types []string
	// MaxAge is feed.max_age, MaxArchiveSize feed.max_archive_size, MaxChanged feed.max_changed_records. A zero
	// MaxArchiveSize or MaxChanged takes its default.
	MaxAge         time.Duration
	MaxArchiveSize int64
	MaxChanged     int
}

// tuning is the part of the options that a reload replaces as a whole. Every reader takes it with tuned.
type tuning struct {
	client Doer
	// types are the types of Settings.Types that have an OSV ecosystem, sorted.
	types          []string
	maxAge         time.Duration
	maxArchiveSize int64
	maxChanged     int
}

func newTuning(s Settings) *tuning {
	t := &tuning{client: s.Client, maxAge: s.MaxAge, maxArchiveSize: orDefault(s.MaxArchiveSize, DefaultMaxArchiveSize),
		maxChanged: orDefault(s.MaxChanged, DefaultMaxChanged)}
	for _, typ := range s.Types {
		if _, ok := directories[typ]; ok && !slices.Contains(t.types, typ) {
			t.types = append(t.types, typ)
		}
	}
	slices.Sort(t.types)
	return t
}

func (f *Feed) tuned() *tuning { return f.tune.Load() }

// readTimes reads the time of the last complete update of each type from the database.
func (f *Feed) readTimes(ctx context.Context, types []string) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	for _, typ := range types {
		src, err := f.opts.Store.FeedSource(ctx, directories[typ])
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("feed: %w", err)
		}
		out[typ] = src.ReadAt
	}
	return out, nil
}

// PrepareReload checks s and reads the time of the last update of each package type that s adds. It changes nothing
// and returns the function that puts s in force. An update that runs keeps its types; a new type is read by an
// update that starts at once.
func (f *Feed) PrepareReload(ctx context.Context, s Settings) (commit func(), err error) {
	switch {
	case s.MaxAge <= 0:
		return nil, errors.New("feed: the maximum feed age must be larger than 0")
	case s.MaxArchiveSize < 0, s.MaxChanged < 0:
		return nil, errors.New("feed: a limit must not be negative")
	}
	cur := f.tuned()
	if s.Client == nil {
		s.Client = cur.client
	}
	next := newTuning(s)
	var added []string
	for _, typ := range next.types {
		if !slices.Contains(cur.types, typ) {
			added = append(added, typ)
		}
	}
	readAt, err := f.readTimes(ctx, added)
	if err != nil {
		return nil, err
	}
	return func() {
		f.mu.Lock()
		for typ, t := range readAt {
			f.readAt[typ] = t
		}
		f.mu.Unlock()
		f.tune.Store(next)
		if len(added) > 0 {
			select {
			case f.kick <- struct{}{}:
			default:
			}
		}
	}, nil
}
