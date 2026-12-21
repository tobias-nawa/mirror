// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package scrub runs the scrub of this node: a pass reads every file under blobs/ and quarantine/ and compares its
// sha256 with its name, once per cache.scrub_interval and at most cache.scrub_rate bytes per second
// (docs/concepts/09-storage-and-cache.md, "Scrub"). A damaged blob moves to quarantine and raises blob-damaged, as on
// a serve; a pass that runs longer than the interval raises scrub-slow and continues. The progress is node state in
// the database, so a pass continues after a restart where it stopped.
package scrub

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The alert kinds of the scrub (docs/concepts/12-alerts-and-metrics.md).
const (
	kindDamaged = "blob-damaged"
	kindSlow    = "scrub-slow"
)

const (
	// saveEvery is how often a pass stores its position. A crash repeats at most this much reading, and the pass
	// writes one small row in this time, whatever the number of files.
	saveEvery = 10 * time.Second
	// retryAfter is the wait after a pass failed, such as when the database or the storage folder cannot be read.
	retryAfter = time.Minute
	// recheck bounds a wait for the next pass, so that a reload of cache.scrub_interval takes effect within it.
	recheck = time.Minute
	// stopTimeout bounds the write of the position when the job stops.
	stopTimeout = 5 * time.Second
)

// Settings are the settings of the scrub in force.
type Settings struct {
	// Interval is cache.scrub_interval: every file is read once in this time.
	Interval time.Duration
	// Rate is cache.scrub_rate in bytes per second.
	Rate int64
}

// Options are what New needs. Blobs, Store, and Settings are required.
//
// The settings are read before each wait and each pass, and again during a pass every saveEvery, so a reload
// changes the rate and the interval of the pass that runs.
type Options struct {
	Blobs *blob.Store
	Store *store.Store
	// Settings returns the settings in force.
	Settings func() Settings
	// Audit is the audit log of the node, for the entry of a damaged file. Nil writes no entry.
	Audit *audit.Log
	// Alerts is the alert state of the node. Nil logs an alert instead.
	Alerts *alerts.Alerts
	// Record is called with every finding of a damaged file before its alert, to record it in the database. An
	// error stops the pass, which continues after retryAfter from the same position. Nil records nothing.
	Record func(context.Context, blob.Finding) error
	// Now is the clock. Nil means time.Now.
	Now    func() time.Time
	Logger *slog.Logger
}

// Job is the scrub of one node. Run runs it; a second Run at the same time is refused, so a node runs one pass at a
// time.
type Job struct {
	opts    Options
	running atomic.Bool
}

// New checks the options.
func New(opts Options) (*Job, error) {
	if opts.Blobs == nil || opts.Store == nil || opts.Settings == nil {
		return nil, errors.New("scrub: the storage folder, the database, and the settings are required")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Job{opts: opts}, nil
}

// ErrRunning means Run was called while the job runs.
var ErrRunning = errors.New("scrub: a pass runs already on this node")

// Run waits for each pass and runs it until ctx ends. It returns ErrRunning when the job runs already, and nil when
// ctx ended. A pass that stops stores its position first.
func (j *Job) Run(ctx context.Context) error {
	if !j.running.CompareAndSwap(false, true) {
		return ErrRunning
	}
	defer j.running.Store(false)
	for ctx.Err() == nil {
		if err := j.next(ctx); err != nil && ctx.Err() == nil {
			// The error comes from the database or the storage folder, never from a request.
			j.opts.Logger.Error("the scrub failed and tries again", "error", err)
			sleep(ctx, retryAfter)
		}
	}
	return nil
}

// next waits until the next pass is due, unless one was stopped, and runs it.
func (j *Job) next(ctx context.Context) error {
	p, err := j.opts.Store.ScrubProgress(ctx)
	if err != nil {
		return err
	}
	if p.PassStartedAt.IsZero() {
		if !j.waitDue(ctx, p.LastStartedAt) {
			return nil
		}
		p.PassStartedAt, p.Area, p.After, p.Percent = j.opts.Now().UTC(), blob.AreaBlobs.String(), "", 0
		if err := j.opts.Store.PutScrubProgress(ctx, p); err != nil {
			return err
		}
	}
	return j.pass(ctx, p)
}

// waitDue waits until one interval after last, the start of the last pass, and reports whether it is due. A node
// whose scrub never ran starts at once. A start in the future, after the clock of the host was set back, counts as
// now: otherwise the scrub would stop until that date.
func (j *Job) waitDue(ctx context.Context, last time.Time) bool {
	if now := j.opts.Now(); last.After(now) {
		j.opts.Logger.Warn("the last pass of the scrub started after the current time; the clock was set back, "+
			"and the next pass starts one interval from now", "last_started_at", last.Format(time.RFC3339))
		last = now
	}
	for {
		if last.IsZero() {
			return ctx.Err() == nil
		}
		d := last.Add(j.opts.Settings().Interval).Sub(j.opts.Now())
		if d <= 0 {
			return ctx.Err() == nil
		}
		if !sleep(ctx, min(d, recheck)) {
			return false
		}
	}
}

// sleep waits d and reports false when ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// pass runs the pass of p from its position to its end.
func (j *Job) pass(ctx context.Context, p store.ScrubProgress) error {
	s := j.opts.Settings()
	if s.Interval <= 0 || s.Rate <= 0 {
		return fmt.Errorf("scrub: interval %v and rate %d must be above zero", s.Interval, s.Rate)
	}
	from, err := position(p)
	if err != nil {
		return err
	}
	r := &run{j: j, p: p, interval: s.Interval, limit: blob.NewRateLimit(s.Rate), saved: j.opts.Now()}
	err = j.opts.Blobs.Scrub(ctx, blob.ScrubOptions{Limit: r.limit, From: from, Visit: func(f blob.Finding) error {
		return r.visit(ctx, f)
	}})
	if err != nil {
		// The position is stored also when ctx ended, so the next start continues from it.
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
		defer cancel()
		return errors.Join(err, j.opts.Store.PutScrubProgress(wctx, r.p))
	}
	return r.finish(ctx)
}

// position is the place of p in the order of a pass.
func position(p store.ScrubProgress) (blob.Position, error) {
	var pos blob.Position
	switch p.Area {
	case blob.AreaBlobs.String():
		pos.Area = blob.AreaBlobs
	case blob.AreaQuarantine.String():
		pos.Area = blob.AreaQuarantine
	default:
		return pos, fmt.Errorf("scrub: the stored position is in no known area: %q", p.Area)
	}
	if p.After == "" {
		return pos, nil
	}
	d, err := blob.ParseDigest(p.After)
	if err != nil {
		return pos, fmt.Errorf("scrub: the stored position: %w", err)
	}
	pos.After = d
	return pos, nil
}

// percent is the share of a pass that is done after the file d of area a. A name is a sha256, and sha256 sums are
// spread evenly, so the first two bytes of the name are its place among the blobs. Quarantine, which holds few
// files, is the last percent.
func percent(a blob.Area, d blob.Digest) int {
	if a != blob.AreaBlobs {
		return 99
	}
	b := d.Bytes()
	return (int(b[0])<<8 | int(b[1])) * 99 / 65536
}
