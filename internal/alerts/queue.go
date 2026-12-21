// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"context"
	"errors"
	"fmt"

	"github.com/tobias-nawa/mirror/internal/store"
)

// maxPending bounds the raises and clears held in memory while the database cannot be written. Starting value: the
// kinds that a node raises without a request are few, so 256 holds many minutes of them.
const maxPending = 256

// pendingWrite is a raise or clear held in memory, with its kind for the log.
type pendingWrite struct {
	kind string
	run  func(context.Context) (Change, error)
}

// errRefused is a write that can never succeed: an alert that the rules of this package or of the table refuse. It
// is never held in memory.
var errRefused = errors.New("alerts: the alert is refused")

// alone runs one write of Raise or Clear after the ones held in memory, logs its change, and holds it in memory
// when it fails and can succeed later.
func (a *Alerts) alone(ctx context.Context, kind string, run func(context.Context) (Change, error)) error {
	if !Known(kind) {
		return fmt.Errorf("alerts: unknown kind %q", kind)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.pending) > 0 {
		if len(a.pending) >= maxPending {
			a.logger.Error("an alert cannot be stored, and the alerts held in memory are full; it is lost",
				"alert", kind)
			return errors.New("alerts: the alerts held in memory are full")
		}
		a.pending = append(a.pending, pendingWrite{kind: kind, run: run})
		if err := a.flushLocked(ctx); err != nil {
			a.logger.Error("an alert waits in memory behind the alerts that the database did not take yet",
				"alert", kind)
			return err
		}
		return nil
	}
	c, err := run(ctx)
	switch {
	case err == nil:
		a.Log(c)
		return nil
	case refused(err):
		a.logger.Error("an alert was refused by its rules; it is lost", "alert", kind)
		return err
	}
	a.pending = append(a.pending, pendingWrite{kind: kind, run: run})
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
