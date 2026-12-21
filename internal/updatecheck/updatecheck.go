// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package updatecheck is the daily check of `mirror serve` for a new release of mirror (docs/concepts/15-updates.md,
// The daily check): it fetches the signed release files, runs the checks of the package release, keeps the result
// in the database, and raises the alerts of the check update. It installs nothing (decision 0031).
package updatecheck

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/release"
	"github.com/tobias-nawa/mirror/internal/releasefiles"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The outcomes of a check, as the database keeps them.
const (
	Newest    = "newest"
	Available = "available"
	Cooldown  = "cooldown"
	Failed    = "failed"
	Refused   = "refused"
)

// The alert kinds of the check update (docs/concepts/12-alerts-and-metrics.md).
const (
	alertFailed    = "update-check-failed"
	alertRefused   = "release-refused"
	alertFreshness = "release-freshness-unknown"
	alertAvailable = "update-available"
)

// maxReason bounds a stored reason, as the table does.
const maxReason = 1000

// Alerter raises and clears alerts; *alerts.Alerts is the one mirror uses.
type Alerter interface {
	Raise(ctx context.Context, ev alerts.Event) error
	Clear(ctx context.Context, kind string, subject alerts.Subject) error
}

// CheckFunc runs the checks of a manifest; release.Check is the one mirror uses.
type CheckFunc func(release.Input, release.State, release.Request) (release.Result, error)

// Options configure the check. Store, Alerts, and Source are required.
type Options struct {
	Store  *store.Store
	Alerts Alerter
	Source releasefiles.Source
	// Check nil means release.Check, against the keys inside the binary.
	Check CheckFunc
	// Running is the version of this program, Floor the sequence number of its release.
	Running string
	Floor   uint64
	// Cooldown returns policy.cooldown in force.
	Cooldown func() time.Duration
	// Enabled returns update.check in force; nil means on.
	Enabled func() bool
	// Now nil means time.Now.
	Now    func() time.Time
	Logger *slog.Logger
	// Minute is the minute of the day, UTC, at which Run checks: 0 to 1439, from PickMinute.
	Minute int
	// After nil means time.After; tests replace the wait.
	After func(time.Duration) <-chan time.Time
}

// Checker is the daily check of one node.
type Checker struct {
	o Options
}

// New checks o and returns the check.
func New(o Options) (*Checker, error) {
	if o.Store == nil || o.Alerts == nil || o.Source == nil || o.Cooldown == nil {
		return nil, errors.New("update check: it needs the database, the alerts, the release files, and the cooldown")
	}
	if o.Minute < 0 || o.Minute >= minutesPerDay {
		return nil, fmt.Errorf("update check: the minute %d is not a minute of the day", o.Minute)
	}
	if o.Check == nil {
		o.Check = release.Check
	}
	if o.Enabled == nil {
		o.Enabled = func() bool { return true }
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.After == nil {
		o.After = time.After
	}
	return &Checker{o: o}, nil
}

// Enabled reports whether update.check is on.
func (c *Checker) Enabled() bool { return c.o.Enabled() }

// Last returns the stored result, or an error that wraps store.ErrNotFound before the first check.
func (c *Checker) Last(ctx context.Context) (store.UpdateCheck, error) {
	return c.o.Store.UpdateCheck(ctx)
}

// Once runs one check and stores its result. An error means the result could not be stored or an alert could not
// be written; a failed fetch or a refused manifest is a result, not an error.
func (c *Checker) Once(ctx context.Context) (store.UpdateCheck, error) {
	now := c.o.Now().UTC()
	prev, err := c.o.Store.UpdateCheck(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return store.UpdateCheck{}, err
	}
	next := prev
	next.Sequence = max(prev.Sequence, c.o.Floor)
	next.CheckedAt, next.Reason, next.Freshness = now, "", ""
	var alertErr error
	in, err := c.o.Source.Signed(ctx)
	if err != nil {
		next.Outcome, next.Reason = Failed, reason(err)
		alertErr = c.raise(ctx, alertFailed, alerts.Subject{}, now)
	} else {
		alertErr = errors.Join(c.o.Alerts.Clear(ctx, alertFailed, alerts.Subject{}), c.accept(ctx, in, &next, now))
	}
	if err := c.o.Store.PutUpdateCheck(ctx, next); err != nil {
		return store.UpdateCheck{}, errors.Join(err, alertErr)
	}
	c.log(next)
	return next, alertErr
}

// accept runs the checks on the fetched files and sets the result in next.
func (c *Checker) accept(ctx context.Context, in release.Input, next *store.UpdateCheck, now time.Time) error {
	res, err := c.o.Check(in, release.State{Sequence: next.Sequence, Revoked: next.Revoked},
		release.Request{Now: now})
	if err != nil {
		next.Outcome, next.Reason = Refused, reason(err)
		return c.raise(ctx, alertRefused, alerts.Subject{}, now)
	}
	next.Sequence, next.Revoked = res.State.Sequence, res.State.Revoked
	errs := []error{c.o.Alerts.Clear(ctx, alertRefused, alerts.Subject{})}
	if res.RevokeOnly {
		// A manifest below the highest number that revokes a key names no release to offer.
		next.Outcome = Newest
		return errors.Join(errs...)
	}
	if res.Fresh != nil {
		next.Freshness = reason(res.Fresh)
		errs = append(errs, c.raise(ctx, alertFreshness, alerts.Subject{}, now))
	} else {
		errs = append(errs, c.o.Alerts.Clear(ctx, alertFreshness, alerts.Subject{}))
	}
	errs = append(errs, c.offer(ctx, res, next, now))
	return errors.Join(errs...)
}

// offer compares the accepted release with the running version and raises update-available once its cooldown
// passed. The alert of an older release ends, so one alert names the newest version.
func (c *Checker) offer(ctx context.Context, res release.Result, next *store.UpdateCheck, now time.Time) error {
	m := res.Manifest()
	old := next.Version
	next.GoodAt, next.Version, next.Published = now, m.Version, m.Published
	next.Offered = res.Offered(c.o.Cooldown())
	var errs []error
	if old != "" && old != m.Version {
		errs = append(errs, c.o.Alerts.Clear(ctx, alertAvailable, alerts.Subject{Version: old}))
	}
	newer, err := res.Newer(c.o.Running)
	switch {
	case err != nil:
		// A build without a release version, such as dev, cannot be compared: it is offered nothing.
		next.Outcome, next.Reason = Newest, "this program has no release version to compare: "+reason(err)
	case !newer:
		next.Outcome = Newest
		errs = append(errs, c.o.Alerts.Clear(ctx, alertAvailable, alerts.Subject{Version: m.Version}))
	case now.Before(next.Offered):
		next.Outcome = Cooldown
	default:
		next.Outcome = Available
		errs = append(errs, c.raise(ctx, alertAvailable, alerts.Subject{Version: m.Version}, now))
	}
	return errors.Join(errs...)
}

func (c *Checker) raise(ctx context.Context, kind string, s alerts.Subject, now time.Time) error {
	return c.o.Alerts.Raise(ctx, alerts.Event{Kind: kind, Subject: s, At: now})
}

// log writes one line per check. It names the outcome and, for a release that passed the signature check, its
// version; never a reason, which can hold text of the release page.
func (c *Checker) log(u store.UpdateCheck) {
	switch u.Outcome {
	case Available, Cooldown:
		c.o.Logger.Info("update check: a newer version of mirror is out", "outcome", u.Outcome, "version",
			u.Version, "offered", u.Offered.Format(time.RFC3339))
	case Failed, Refused:
		c.o.Logger.Warn("update check: see mirror update check", "outcome", u.Outcome)
	default:
		c.o.Logger.Info("update check: no newer version of mirror", "outcome", u.Outcome)
	}
}

// reason is the text of err as the table keeps it: valid UTF-8, at most maxReason bytes.
func reason(err error) string {
	s := strings.ToValidUTF8(err.Error(), "?")
	if len(s) > maxReason {
		s = strings.ToValidUTF8(s[:maxReason-3], "") + "..."
	}
	return s
}
