// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// Starting values of the update. No source sets them.
const (
	// DefaultInterval is the time between two updates. It is well below the 24 hours of feed.max_age
	// (docs/concepts/03-security-defaults.md), so 23 failed updates in a row still leave the data current.
	DefaultInterval = time.Hour
	// DefaultUpdateTimeout bounds one update. It is below DefaultInterval, so two updates never run at once.
	DefaultUpdateTimeout = 50 * time.Minute
	// DefaultWorkers is the number of records an increment fetches at once. Increments are small: 19 MAL records
	// of npm changed in the 24 hours before 2026-12-19T19:30Z.
	DefaultWorkers = 8
	// DefaultMaxArchiveSize and DefaultMaxChanged are the defaults of feed.max_archive_size and
	// feed.max_changed_records in internal/config.
	DefaultMaxArchiveSize = 1 << 30
	DefaultMaxChanged     = 5000
)

// Doer sends one HTTP request. The *upstream.Client of NewClient is the one mirror uses: HTTPS to the export only,
// with size and time limits.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Auditor writes the audit log entries of the feed. The feed does not write the audit log itself: only the core and
// the apply function do (docs/concepts/06-architecture.md).
type Auditor interface {
	// Marked writes the entry malware.mark of a new quarantine mark, in the transaction that stores the mark, so
	// that both commit together (decision 0027). An error undoes the mark.
	Marked(ctx context.Context, a *store.Agreed, m store.QuarantineMark) error
	// Updated writes the entry feed.update of the update of one package type. An error fails the update: its read
	// time does not move.
	Updated(ctx context.Context, a *store.Agreed, r Result) error
}

// Result is what one update of one package type did.
type Result struct {
	Type      string
	Ecosystem string
	// Start is the start of the update, and the read time of the package type when Err is nil.
	Start time.Time
	// Archive is set when the update downloaded the archive of the package type.
	Archive bool
	// Stored and Marked count the records stored and the quarantine marks written.
	Stored, Marked int
	// Removed are the ids of the records removed: the list no longer names them, and the export answers 404. The
	// removal commits with the audit log entry of the update, and only when the update succeeded.
	Removed []string
	// Skipped counts the ids left out because they have the form of a token of mirror (tokenLike).
	Skipped int
	// Unreadable are the ids of the records that did not parse and block every version of the packages they name.
	Unreadable []string
	// Err is the error of the update, or nil.
	Err error
}

// Options configures a Feed. Store, Client, Types, MaxAge, Audit, and TempDir are required.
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
	Audit  Auditor
	// AlertsLogged is set when Audit keeps the alerts of the feed and logs them; the feed then writes no alert line
	// of its own, so each alert has one line.
	AlertsLogged bool
	// TempDir is a private folder of mirror, such as the folder of the database. An archive is written there while
	// it is read, and removed afterwards.
	TempDir string
	// Now is the clock. Nil means time.Now.
	Now    func() time.Time
	Logger *slog.Logger
	// MaxArchiveSize is feed.max_archive_size, MaxChanged feed.max_changed_records. Interval, UpdateTimeout,
	// Workers, MaxArchiveSize, and MaxChanged take their defaults when zero.
	MaxArchiveSize int64
	MaxChanged     int
	Interval       time.Duration
	UpdateTimeout  time.Duration
	Workers        int
}

// Feed reads the malware feed into the database and answers whether a version is reported. It is safe for
// concurrent use.
type Feed struct {
	// opts are the options of New. Client, Types, MaxAge, MaxArchiveSize, and MaxChanged are read from tune, which
	// a reload replaces.
	opts   Options
	tune   atomic.Pointer[tuning]
	kick   chan struct{}
	update sync.Mutex
	mu     sync.RWMutex
	readAt map[string]time.Time // by package type
}

// New checks opts, removes archives that an update left behind when mirror stopped, and reads the time of the last
// complete update of each type from the database.
func New(ctx context.Context, opts Options) (*Feed, error) {
	switch {
	case opts.Store == nil, opts.Client == nil, opts.Audit == nil, opts.TempDir == "":
		return nil, errors.New("feed: the database, the HTTP client, the audit log, and the temp folder are required")
	case opts.MaxAge <= 0:
		return nil, errors.New("feed: the maximum feed age must be larger than 0")
	case opts.Interval < 0, opts.UpdateTimeout < 0, opts.Workers < 0, opts.MaxArchiveSize < 0, opts.MaxChanged < 0:
		return nil, errors.New("feed: a limit must not be negative")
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
	opts.Workers = orDefault(opts.Workers, DefaultWorkers)
	opts.MaxArchiveSize = orDefault(opts.MaxArchiveSize, DefaultMaxArchiveSize)
	opts.MaxChanged = orDefault(opts.MaxChanged, DefaultMaxChanged)
	if err := removeArchives(opts.TempDir); err != nil {
		return nil, err
	}
	f := &Feed{opts: opts, readAt: map[string]time.Time{}, kick: make(chan struct{}, 1)}
	t := newTuning(Settings{Client: opts.Client, Types: opts.Types, MaxAge: opts.MaxAge,
		MaxArchiveSize: opts.MaxArchiveSize, MaxChanged: opts.MaxChanged})
	readAt, err := f.readTimes(ctx, t.types)
	if err != nil {
		return nil, err
	}
	f.readAt = readAt
	f.tune.Store(t)
	return f, nil
}

func orDefault[T time.Duration | int | int64](v, def T) T {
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
		case <-f.kick:
			// A reload added a package type, which has no data until it is read.
			t.Stop()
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
	for _, typ := range f.tuned().types {
		if err := f.updateType(ctx, typ); err != nil {
			// The error text can hold text from the export, so the log leaves it out; the feed.update audit log
			// entry has it.
			args := []any{"alert", "feed-update-failed", "type", typ}
			if errors.Is(err, errNotStored) {
				// The alert of Audit did not commit with the update, so the feed logs it itself.
				f.opts.Logger.Warn(msgUpdateFailed, args...)
			} else {
				f.alertLine(msgUpdateFailed, args...)
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// The log lines of the alerts of the feed.
const (
	msgUpdateFailed = "alert: the malware feed cannot be updated; mirror blocks every version of the package type " +
		"once its feed data is older than feed.max_age. The feed.update entry of the audit log has the reason"
	msgUnreadable = "alert: a record of the malware feed does not parse; mirror blocks every version of the " +
		"packages it names"
	msgSkipped = "alert: the malware feed names a record id in the form of a token of mirror; the record is left out"
)

// errNotStored is an update whose feed.update entry, and with it the alerts that Audit keeps, did not commit.
var errNotStored = errors.New("the audit log entry of the update was not stored")

// unstoredAlerts logs the alerts of res that Audit would have kept, after the transaction of its feed.update entry
// failed. Without AlertsLogged the feed logged them as they happened.
func (f *Feed) unstoredAlerts(res Result) {
	if !f.opts.AlertsLogged {
		return
	}
	if res.Skipped > 0 {
		f.opts.Logger.Warn(msgSkipped, "alert", "feed-record-skipped", "ecosystem", res.Ecosystem)
	}
	if len(res.Unreadable) > 0 {
		f.opts.Logger.Warn(msgUnreadable, "alert", "feed-record-unreadable", "ecosystem", res.Ecosystem)
	}
}

// alertLine writes the log line of an alert of the feed, unless Audit logs the alerts.
func (f *Feed) alertLine(msg string, args ...any) {
	if !f.opts.AlertsLogged {
		f.opts.Logger.Warn(msg, args...)
	}
}

// LastRead returns the start of the last complete update of the package type whose data is oldest, or the zero
// time while any type has none: a node is ready only when every type it serves has current data. With no type that
// has an OSV ecosystem it returns the current time, as Lookup answers for such a type.
func (f *Feed) LastRead(context.Context) (time.Time, error) {
	types := f.tuned().types
	if len(types) == 0 {
		return f.opts.Now(), nil
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	var oldest time.Time
	for _, typ := range types {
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

// ReadTimes returns the start of the last complete update of each package type that has one.
func (f *Feed) ReadTimes() map[string]time.Time {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make(map[string]time.Time, len(f.readAt))
	for typ, t := range f.readAt {
		if !t.IsZero() {
			out[typ] = t
		}
	}
	return out
}

func (f *Feed) setReadAt(typ string, t time.Time) {
	f.mu.Lock()
	f.readAt[typ] = t
	f.mu.Unlock()
}
