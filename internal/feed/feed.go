// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// Starting values of the update. No source sets them.
const (
	// DefaultInterval is the time between two updates. It is well below the 24 hours of feed.max_age
	// (docs/concepts/03-security-defaults.md), so 23 failed updates in a row still leave the data current.
	DefaultInterval = time.Hour
	// DefaultUpdateTimeout bounds one update. It is below DefaultInterval, so two updates never run at once. An
	// update that runs out of time keeps what it stored, and the next one fetches the rest.
	DefaultUpdateTimeout = 50 * time.Minute
	// DefaultWorkers is the number of records fetched at once. The first update of PyPI (12,255 MAL records) took
	// 4 minutes 44 seconds with 8 and 97 seconds with 32 on 2026-12-19; at that rate the 226,000 MAL records of npm
	// take about 30 minutes, within DefaultUpdateTimeout.
	DefaultWorkers = 32
)

// Doer sends one HTTP request. The *upstream.Client of NewClient is the one mirror uses: HTTPS to the export only,
// with size and time limits.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// MarkFunc is called in the transaction that stores a new quarantine mark, so that the mark and its audit log entry
// commit together (decision 0027).
type MarkFunc func(ctx context.Context, a *store.Agreed, m store.QuarantineMark) error

// Options configures a Feed. Store, Client, Types, MaxAge, and Marked are required.
type Options struct {
	Store  *store.Store
	Client Doer
	// BaseURL is the root of the OSV export. Empty means DefaultBaseURL.
	BaseURL string
	// Types are the package types whose feed data is read: the types of the configured mirrors. A type without an
	// OSV ecosystem, such as oci, is left out.
	Types []string
	// MaxAge is feed.max_age.
	MaxAge time.Duration
	// Marked writes the audit log entry of a new quarantine mark.
	Marked MarkFunc
	// Now is the clock. Nil means time.Now.
	Now    func() time.Time
	Logger *slog.Logger
	// Interval, UpdateTimeout, and Workers take their defaults when zero.
	Interval      time.Duration
	UpdateTimeout time.Duration
	Workers       int
}

// Feed reads the malware feed into the database and answers whether a version is reported. It is safe for
// concurrent use.
type Feed struct {
	opts   Options
	types  []string // the types of Options.Types that have an OSV ecosystem, sorted
	update sync.Mutex
	mu     sync.RWMutex
	readAt map[string]time.Time // by package type
}

// New checks opts and reads the time of the last complete update of each type from the database.
func New(ctx context.Context, opts Options) (*Feed, error) {
	switch {
	case opts.Store == nil, opts.Client == nil, opts.Marked == nil:
		return nil, errors.New("feed: the database, the HTTP client, and the audit function are required")
	case opts.MaxAge <= 0:
		return nil, errors.New("feed: the maximum feed age must be larger than 0")
	case opts.Interval < 0, opts.UpdateTimeout < 0, opts.Workers < 0:
		return nil, errors.New("feed: the interval, the update time limit, and the workers must not be negative")
	}
	if opts.BaseURL == "" {
		opts.BaseURL = DefaultBaseURL
	}
	opts.BaseURL = strings.TrimSuffix(opts.BaseURL, "/")
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	opts.Interval = orDefault(opts.Interval, DefaultInterval)
	opts.UpdateTimeout = orDefault(opts.UpdateTimeout, DefaultUpdateTimeout)
	if opts.Workers == 0 {
		opts.Workers = DefaultWorkers
	}
	f := &Feed{opts: opts, readAt: map[string]time.Time{}}
	for _, typ := range opts.Types {
		if _, ok := directories[typ]; ok && !slices.Contains(f.types, typ) {
			f.types = append(f.types, typ)
		}
	}
	slices.Sort(f.types)
	for _, typ := range f.types {
		src, err := opts.Store.FeedSource(ctx, directories[typ])
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("feed: %w", err)
		}
		f.readAt[typ] = src.ReadAt
	}
	return f, nil
}

func orDefault(v, def time.Duration) time.Duration {
	if v == 0 {
		return def
	}
	return v
}

// Run updates the feed now and then every Interval after the end of the last update, until ctx ends. A failed
// update raises an alert in the log; the next one starts on time.
func (f *Feed) Run(ctx context.Context) {
	for {
		_ = f.Update(ctx)
		t := time.NewTimer(f.opts.Interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// Update reads the feed data of every type once, within UpdateTimeout. It returns the errors of the types that
// failed; their data stays as it was, and their read time does not move. Each failure is logged as an alert.
func (f *Feed) Update(ctx context.Context) error {
	f.update.Lock()
	defer f.update.Unlock()
	ctx, cancel := context.WithTimeout(ctx, f.opts.UpdateTimeout)
	defer cancel()
	var errs []error
	for _, typ := range f.types {
		if err := f.updateType(ctx, typ); err != nil {
			f.opts.Logger.Error("alert: the malware feed cannot be updated; mirror blocks every version of the "+
				"package type once its feed data is older than feed.max_age", "alert", "feed-update-failed",
				"type", typ, "error", err)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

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
		e, err := decodeEntry(typ, m)
		if err != nil {
			return Answer{}, err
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
	return !readAt.IsZero() && age >= 0 && age <= f.opts.MaxAge
}

// LastRead returns the start of the last complete update of the package type whose data is oldest, or the zero
// time while any type has none: a node is ready only when every type it serves has current data. With no type that
// has an OSV ecosystem it returns the current time, as Lookup answers for such a type.
func (f *Feed) LastRead(context.Context) (time.Time, error) {
	if len(f.types) == 0 {
		return f.opts.Now(), nil
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	var oldest time.Time
	for _, typ := range f.types {
		t := f.readAt[typ]
		if t.IsZero() {
			return time.Time{}, nil
		}
		if oldest.IsZero() || t.Before(oldest) {
			oldest = t
		}
	}
	return oldest, nil
}

func (f *Feed) setReadAt(typ string, t time.Time) {
	f.mu.Lock()
	f.readAt[typ] = t
	f.mu.Unlock()
}
