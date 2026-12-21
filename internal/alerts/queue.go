// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// maxPending bounds the raises and clears held in memory while the database cannot be written. Starting value: the
// kinds that a node raises without a request are few, and identical raises merge into one (see merge), so 256 holds
// many minutes of them.
const maxPending = 256

// pendingWrite is a raise or clear held in memory, with its kind for the log.
type pendingWrite struct {
	kind string
	// held is a raise that identical raises behind it merge into; nil for a clear and for a raise that is an alert
	// of its own each time.
	held *held
	// clears marks a clear: a raise of its kind never merges past it.
	clears bool
	run    func(context.Context) (Change, error)
}

// held is a raise of n events of one kind and subject, the first at first and the last at ev.At.
type held struct {
	ev    Event
	n     int64
	first time.Time
}

// firstAt is the time of the first event of h, at for a raise of one event.
func (h *held) firstAt(at time.Time) time.Time {
	if !h.first.IsZero() && h.first.Before(at) {
		return h.first
	}
	return at
}

// same reports whether ev is an event that h counts: the same kind, subject, severity, and cause, and no entry of
// its own to link.
func (h *held) same(ev Event) bool {
	return h.ev.Kind == ev.Kind && h.ev.Severity == ev.Severity && h.ev.Cause == ev.Cause &&
		h.ev.Subject.key(ev.Kind, "", false) == ev.Subject.key(ev.Kind, "", false)
}

// Raise raises the alert of ev in a transaction of its own, or folds ev into the active alert of its key, and logs
// the change. When the database cannot be written, the raise is held in memory, logged, and written by the next
// Sweep (docs/concepts/12-alerts-and-metrics.md, "Where the state is kept").
func (a *Alerts) Raise(ctx context.Context, ev Event) error {
	if ev.At.IsZero() {
		ev.At = a.now().UTC()
	}
	h := &held{ev: ev, n: 1, first: ev.At}
	p := pendingWrite{kind: ev.Kind, run: func(ctx context.Context) (Change, error) {
		var c Change
		err := a.write(ctx, scopeOf(ev.Kind, ev.Subject), func(w *store.AuditWriter) error {
			var err error
			c, err = a.raiseIn(ctx, w, h)
			return err
		})
		return c, err
	}}
	// An event with an entry links it, and a kind that folds nothing is an alert each time: neither merges.
	if k, ok := kinds[ev.Kind]; ok && ev.Entry == nil && k.folds(ev.Subject) {
		p.held = h
	}
	return a.alone(ctx, p)
}

// Clear clears the active alert of kind and subject in a transaction of its own, and logs it. A clear of a kind
// that ends with an acknowledgment is an error.
func (a *Alerts) Clear(ctx context.Context, kind string, subject Subject) error {
	at := a.now().UTC()
	return a.alone(ctx, pendingWrite{kind: kind, clears: true, run: func(ctx context.Context) (Change, error) {
		var c Change
		err := a.write(ctx, scopeOf(kind, subject), func(w *store.AuditWriter) error {
			var err error
			c, err = a.clearAt(ctx, w, kind, subject, at)
			return err
		})
		return c, err
	}})
}

// merge counts the raise p in an identical raise held in memory and reports whether it did. Tries of a login on a
// port while the database is down are one raise each; merged, they take one place, and the alerts of other kinds
// behind them still fit. A raise moves only before writes of other alerts, whose order to it does not matter, and
// never before a clear of its kind.
func (a *Alerts) merge(p pendingWrite) bool {
	if p.held == nil {
		return false
	}
	for i := len(a.pending) - 1; i >= 0; i-- {
		q := a.pending[i]
		if q.kind != p.kind {
			continue
		}
		if q.clears {
			return false
		}
		if q.held == nil || !q.held.same(p.held.ev) {
			continue
		}
		q.held.n++
		if p.held.ev.At.Before(q.held.first) {
			q.held.first = p.held.ev.At
		}
		q.held.ev.At = later(q.held.ev.At, p.held.ev.At)
		return true
	}
	return false
}

// errRefused is a write that can never succeed: an alert that the rules of this package or of the table refuse. It
// is never held in memory.
var errRefused = errors.New("alerts: the alert is refused")

// alone runs one write of Raise or Clear after the ones held in memory, logs its change, and holds it in memory
// when it fails and can succeed later.
func (a *Alerts) alone(ctx context.Context, p pendingWrite) error {
	kind := p.kind
	if !Known(kind) {
		return fmt.Errorf("alerts: unknown kind %q", kind)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.pending) > 0 {
		if a.merge(p) {
			return a.flushLocked(ctx)
		}
		if len(a.pending) >= maxPending {
			a.logger.Error("an alert cannot be stored, and the alerts held in memory are full; it is lost",
				"alert", kind)
			return errors.New("alerts: the alerts held in memory are full")
		}
		a.pending = append(a.pending, p)
		if err := a.flushLocked(ctx); err != nil {
			a.logger.Error("an alert waits in memory behind the alerts that the database did not take yet",
				"alert", kind)
			return err
		}
		return nil
	}
	c, err := p.run(ctx)
	switch {
	case err == nil:
		a.Log(c)
		return nil
	case refused(err):
		a.logger.Error("an alert was refused by its rules; it is lost", "alert", kind)
		return err
	}
	a.pending = append(a.pending, p)
	a.logger.Error("an alert cannot be stored now; it is held in memory and written when the database answers",
		"alert", kind)
	return err
}

// refused reports whether err is a write that fails the same way on every retry.
func refused(err error) bool { return errors.Is(err, errRefused) || store.IsConstraint(err) }

// flush writes the raises and clears held in memory, in their order, until one fails.
func (a *Alerts) flush(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.flushLocked(ctx)
}

// flushLocked is flush with a.mu held. A write that can never succeed is dropped with a log line, so it does not
// hold back the ones behind it.
func (a *Alerts) flushLocked(ctx context.Context) error {
	for len(a.pending) > 0 {
		p := a.pending[0]
		c, err := p.run(ctx)
		switch {
		case err == nil:
			a.Log(c)
		case refused(err):
			a.logger.Error("an alert held in memory was refused by its rules; it is lost", "alert", p.kind)
		default:
			return err
		}
		a.pending[0] = pendingWrite{}
		a.pending = a.pending[1:]
	}
	return nil
}
