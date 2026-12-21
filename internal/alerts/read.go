// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// View is an alert as a token reads it (docs/concepts/12-alerts-and-metrics.md, "Who sees an acknowledgment"): the
// state and the time of the end, never who acknowledged or the note. It has no field for them, so no answer to a
// token can carry them.
type View struct {
	ID, Kind   string
	Severity   Severity
	Scope      Scope
	State      string
	Node       string
	NeedsAck   bool
	Count      int64
	RaisedAt   time.Time
	LastSeenAt time.Time
	// EndedAt is zero while the alert is active.
	EndedAt time.Time
	// EntryNode and EntrySeq name the audit log entry of the event that raised the alert; EntryNode is empty when it
	// has none.
	EntryNode string
	EntrySeq  int64
	Subject   Subject
	Message   string
}

// errDamaged is a stored alert that this version cannot show as it is.
var errDamaged = errors.New("alerts: a stored alert is damaged")

// view returns the view of a stored alert. A kind unknown to this version still shows, with a message that says so.
func view(r store.Alert) (View, error) {
	s, err := decode(r.Subject)
	if err != nil {
		return View{}, fmt.Errorf("%w: %w", errDamaged, err)
	}
	k, ok := kinds[r.Kind]
	msg := k.message
	if !ok {
		msg = "This version of mirror does not know the kind of this alert; a newer node raised it."
	}
	return View{ID: r.ID, Kind: r.Kind, Severity: Severity(r.Severity), Scope: Scope(r.Scope), State: r.State,
		Node: r.Node, NeedsAck: k.ack, Count: r.Count, RaisedAt: r.RaisedAt, LastSeenAt: r.LastSeenAt,
		EndedAt: r.EndedAt, EntryNode: r.RaiseEntryNode, EntrySeq: r.RaiseEntrySeq, Subject: s, Message: msg}, nil
}

// idPattern is the form of an alert id.
var idPattern = regexp.MustCompile(`^[0-9a-f]{24}$`)

// Get returns the alert id, or ErrNotFound.
func (a *Alerts) Get(ctx context.Context, id string) (View, error) {
	if !idPattern.MatchString(id) {
		return View{}, ErrNotFound
	}
	r, err := a.st.Alert(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return View{}, ErrNotFound
	}
	if err != nil {
		return View{}, err
	}
	return view(r)
}

// Filter selects the alerts of List; the zero Filter selects every alert.
type Filter = store.AlertFilter

// Cursor is the position after the last alert of a page.
type Cursor = store.AlertCursor

// CursorOf returns the cursor after v.
func CursorOf(v View) Cursor { return Cursor{RaisedAt: v.RaisedAt, ID: v.ID} }

// ValidID reports whether id has the form of an alert id, for a cursor that a client sent.
func ValidID(id string) bool { return idPattern.MatchString(id) }

// List returns at most limit alerts of f after c, the newest first, and whether more follow.
func (a *Alerts) List(ctx context.Context, f Filter, c Cursor, limit int) ([]View, bool, error) {
	rows, err := a.st.Alerts(ctx, f, c, limit+1)
	if err != nil {
		return nil, false, err
	}
	more := len(rows) > limit
	if more {
		rows = rows[:limit]
	}
	out := make([]View, 0, len(rows))
	for _, r := range rows {
		v, err := view(r)
		if err != nil {
			return nil, false, err
		}
		out = append(out, v)
	}
	return out, more, nil
}

// Active returns the active cluster alerts and the active node alerts of this node, the most severe first, then the
// oldest, at most most of them, and whether more are active.
func (a *Alerts) Active(ctx context.Context, most int) ([]View, bool, error) {
	rows, err := a.st.ActiveAlerts(ctx, a.node)
	if err != nil {
		return nil, false, err
	}
	out := make([]View, 0, len(rows))
	for _, r := range rows {
		v, err := view(r)
		if err != nil {
			return nil, false, err
		}
		out = append(out, v)
	}
	slices.SortStableFunc(out, func(x, y View) int {
		if c := cmp.Compare(y.Severity.rank(), x.Severity.rank()); c != 0 {
			return c
		}
		return x.RaisedAt.Compare(y.RaisedAt)
	})
	if len(out) > most {
		return out[:most], true, nil
	}
	return out, false, nil
}

// CheckStates returns the state of each check that has an active alert in views: the most severe one.
func CheckStates(views []View) map[string]Severity {
	out := map[string]Severity{}
	for _, v := range views {
		c := CheckOf(v.Kind)
		if c == "" {
			c = "cluster"
		}
		if v.Severity.rank() > out[c].rank() {
			out[c] = v.Severity
		}
	}
	return out
}

// Sweep writes the raises and clears held in memory, then deletes the alerts that ended more than alerts.keep_ended
// ago, and returns how many it deleted. Their audit log entries stay.
func (a *Alerts) Sweep(ctx context.Context) (int64, error) {
	if err := a.flush(ctx); err != nil {
		return 0, err
	}
	return a.st.DeleteEndedAlerts(ctx, a.now().UTC().Add(-a.keep()))
}

// Run sweeps every interval until ctx ends, and calls failed with the error of a sweep that failed.
func (a *Alerts) Run(ctx context.Context, interval time.Duration, failed func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if _, err := a.Sweep(ctx); err != nil && ctx.Err() == nil {
			failed(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
