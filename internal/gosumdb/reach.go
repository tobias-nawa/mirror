// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gosumdb

import (
	"context"
	"sync"
	"time"
)

// AlertUnavailable is the alert of a checksum database that this node could not reach for a while. Without the
// database a Go module version without a stored record is blocked with hash-missing.
const AlertUnavailable = "checksum-database-unavailable"

// The window and the least number of lookups of AlertUnavailable: the starting values of
// docs/concepts/12-alerts-and-metrics.md, "Upkeep and capacity".
const (
	unavailableWindow     = 5 * time.Minute
	unavailableMinLookups = 3
)

// reach is the state of AlertUnavailable on this node. The alert is raised when every lookup that asked the database
// failed because it could not be reached, for unavailableWindow and at least unavailableMinLookups lookups. It is
// cleared when lookups reached the database for unavailableWindow and none failed. A failure more than
// unavailableWindow after the last one starts a new run: hours of silence between failures are no outage. A lookup
// answered from the stored answers asks nothing and changes nothing.
type reach struct {
	mu sync.Mutex
	// failSince is the time of the first failed lookup of the current run, lastFail that of the latest one, and
	// fails the number of the run.
	failSince time.Time
	lastFail  time.Time
	fails     int
	// reachedSince is the time of the first lookup that reached the database while the alert is raised, or zero.
	reachedSince time.Time
	raised       bool
}

// failed records a lookup that could not reach the database at now. It reports whether this lookup raised the alert.
func (r *reach) failed(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reachedSince = time.Time{}
	if r.fails == 0 || now.Sub(r.lastFail) > unavailableWindow {
		r.failSince, r.fails = now, 0
	}
	r.fails++
	r.lastFail = now
	if r.raised || r.fails < unavailableMinLookups || now.Sub(r.failSince) < unavailableWindow {
		return false
	}
	r.raised = true
	return true
}

// reached records a lookup that reached the database at now. It reports whether this lookup cleared the alert.
func (r *reach) reached(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fails, r.failSince, r.lastFail = 0, time.Time{}, time.Time{}
	if !r.raised {
		return false
	}
	if r.reachedSince.IsZero() {
		r.reachedSince = now
	}
	if now.Sub(r.reachedSince) < unavailableWindow {
		return false
	}
	r.raised, r.reachedSince = false, time.Time{}
	return true
}

// observe records the outcome of a lookup that ended with ok, and logs the alert when it is raised or cleared. A
// lookup that sent no request, or whose context ended, says nothing about the database. The log line is fixed text:
// the error of x/mod holds the module path and text from the database.
func (d *DB) observe(ctx context.Context, o *ops, ok bool) {
	if ctx.Err() != nil || !o.asked.Load() {
		return
	}
	if !ok && o.unreachable.Load() && !o.notFound.Load() && !o.misbehavior.Load() {
		if d.reach.failed(d.now()) {
			d.raise(AlertUnavailable, true, func() {
				d.logger.Warn("alert: the Go checksum database could not be reached for 5 minutes; a Go module "+
					"version without a stored record is blocked with hash-missing. Check that this node can reach it",
					"alert", AlertUnavailable)
			})
		}
		return
	}
	if d.reach.reached(d.now()) {
		d.raise(AlertUnavailable, false, func() {
			d.logger.Warn("alert cleared: the Go checksum database was reached for 5 minutes",
				"alert", AlertUnavailable)
		})
	}
}
