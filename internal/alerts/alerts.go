// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package alerts keeps the alert state of docs/concepts/12-alerts-and-metrics.md: it raises, folds, clears, and
// deletes alerts, and lets a person acknowledge an alert of an event (decision 0051). Each raise, change of severity,
// clear, and acknowledgment writes its audit log entry in the transaction that changes the alert. mirror sends no
// alert itself: the status endpoint and the admin API show them (decision 0052).
//
// A log line of an alert names the kind, the id, and the severity only. The subject can hold text of a request or
// an upstream, so it stays out of the log; the API and the audit log entry show it.
package alerts

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/store"
)

// MaxActive is the most active alerts of one kind per mirror, or per kind for a kind without a mirror. Past it, one
// summary alert counts the further events (docs/concepts/12-alerts-and-metrics.md, "Folding and limits").
const MaxActive = 100

// DefaultKeepEnded is the time an ended alert is kept when alerts.keep_ended is not set.
const DefaultKeepEnded = 90 * 24 * time.Hour

// MinKeepEnded is the shortest time an ended alert is kept, as alerts.keep_ended allows it: an alert acknowledged
// on a Friday stays to read for weeks (docs/use/config-reference.md, "Alerts").
const MinKeepEnded = 30 * 24 * time.Hour

// Options configure the alert state of one node. Store, Audit, and Node are required.
type Options struct {
	Store *store.Store
	Audit *audit.Log
	// Node is the id of this node.
	Node string
	// Now is the clock. Nil means time.Now.
	Now    func() time.Time
	Logger *slog.Logger
	// KeepEnded returns alerts.keep_ended in force. Nil means DefaultKeepEnded; a time below MinKeepEnded counts as
	// MinKeepEnded.
	KeepEnded func() time.Duration
}

// Alerts is the alert state of one node. It is safe for concurrent use.
type Alerts struct {
	st     *store.Store
	log    *audit.Log
	node   string
	now    func() time.Time
	logger *slog.Logger
	keep   func() time.Duration

	// mu orders the raises and clears of Raise and Clear: while any is held in memory, a later one waits behind it,
	// so a raise and then a clear of the same alert never end raised.
	mu      sync.Mutex
	pending []pendingWrite
	damaged sync.Once
}

// keepEnded returns the time an ended alert is kept.
func (a *Alerts) keepEnded() time.Duration { return max(a.keep(), MinKeepEnded) }

// New checks opts and returns the alert state.
func New(opts Options) (*Alerts, error) {
	if opts.Store == nil || opts.Audit == nil || opts.Node == "" {
		return nil, errors.New("alerts: the alert state needs the database, the audit log, and the node id")
	}
	a := &Alerts{st: opts.Store, log: opts.Audit, node: opts.Node, now: opts.Now, logger: opts.Logger,
		keep: opts.KeepEnded}
	if a.now == nil {
		a.now = time.Now
	}
	if a.logger == nil {
		a.logger = slog.Default()
	}
	if a.keep == nil {
		a.keep = func() time.Duration { return DefaultKeepEnded }
	}
	return a, nil
}

// Event is one event of an alert kind.
type Event struct {
	Kind    string
	Subject Subject
	// Severity is set for a kind whose severity grows, such as certificate-expiring; empty means the severity of
	// the kind.
	Severity Severity
	// Entry is the audit log entry of the event, nil when it has none.
	Entry *audit.Entry
	// Cause is the principal whose own action caused the event: user:<id> of a person, or the operator that
	// audit.Local names. Zero for a pull, a download, or a job of mirror, which cause nothing (decision 0051).
	Cause audit.Actor
	// At is the time of the event. Zero means now; Raise sets it when it is called, so a raise held in memory
	// keeps the time of its event.
	At time.Time
}

// Change is what a write did to one alert. Log writes its line after the commit.
type Change struct {
	ID, Kind string
	Severity Severity
	what     string
}

// The changes that write a log line.
const (
	changeRaised       = "raised"
	changeSeverity     = "severity"
	changeFolded       = ""
	changeCleared      = "cleared"
	changeAcknowledged = "acknowledged"
)

// Log writes the log line of each change: a raise, a change of severity, a clear, and an acknowledgment, at the
// level of the severity. A folded event writes none.
func (a *Alerts) Log(changes ...Change) {
	for _, c := range changes {
		if c.what == changeFolded || c.what == changeRaised && kinds[c.Kind].quiet {
			continue
		}
		level := slog.LevelInfo
		switch c.Severity {
		case Critical:
			level = slog.LevelError
		case Warning:
			level = slog.LevelWarn
		}
		a.logger.Log(context.Background(), level, "alert "+c.what+": "+kinds[c.Kind].message, "alert",
			oneLine(c.Kind), "id", oneLine(c.ID), "severity", string(c.Severity))
	}
}

// oneLine removes CR and LF: an acknowledgment names the alert with a value from the request, so it must not start
// a line of its own in a text log.
func oneLine(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", "")
}

// Raise raises the alert of ev in a transaction of its own, or folds ev into the active alert of its key, and logs
// the change. When the database cannot be written, the raise is held in memory, logged, and written by the next
// Sweep (docs/concepts/12-alerts-and-metrics.md, "Where the state is kept").
func (a *Alerts) Raise(ctx context.Context, ev Event) error {
	if ev.At.IsZero() {
		ev.At = a.now().UTC()
	}
	return a.alone(ctx, ev.Kind, func(ctx context.Context) (Change, error) {
		var c Change
		err := a.write(ctx, scopeOf(ev.Kind, ev.Subject), func(w *store.AuditWriter) error {
			var err error
			c, err = a.RaiseIn(ctx, w, ev)
			return err
		})
		return c, err
	})
}

// Clear clears the active alert of kind and subject in a transaction of its own, and logs it. A clear of a kind
// that ends with an acknowledgment is an error.
func (a *Alerts) Clear(ctx context.Context, kind string, subject Subject) error {
	at := a.now().UTC()
	return a.alone(ctx, kind, func(ctx context.Context) (Change, error) {
		var c Change
		err := a.write(ctx, scopeOf(kind, subject), func(w *store.AuditWriter) error {
			var err error
			c, err = a.clearAt(ctx, w, kind, subject, at)
			return err
		})
		return c, err
	})
}

// write runs fn in one transaction: a change of agreed state for a cluster alert, and of node state for a node
// alert (docs/concepts/12-alerts-and-metrics.md, "Where the state is kept").
func (a *Alerts) write(ctx context.Context, scope Scope, fn func(*store.AuditWriter) error) error {
	if scope == ClusterScope {
		return a.st.WriteAgreed(ctx, func(ag *store.Agreed) error { return fn(ag.AuditLog()) })
	}
	return a.st.WriteAudit(ctx, fn)
}

// scopeOf returns the scope of an alert of kind about s: default-opened is a node alert for a port.
func scopeOf(kind string, s Subject) Scope {
	if kind == "default-opened" && s.Port != "" {
		return NodeScope
	}
	return kinds[kind].scope
}

// RaiseIn raises the alert of ev in the transaction of w, or folds ev into the active alert of its key. The caller
// commits and then calls Log with the change. An alert past MaxActive of its kind and mirror folds into the summary
// alert of both; a kind that folds nothing is an alert of its own each time.
func (a *Alerts) RaiseIn(ctx context.Context, w *store.AuditWriter, ev Event) (Change, error) {
	k, ok := kinds[ev.Kind]
	if !ok {
		return Change{}, fmt.Errorf("%w: unknown kind %q", errRefused, ev.Kind)
	}
	sev := ev.Severity
	if sev == "" {
		sev = k.severity
	}
	if sev.rank() == 0 {
		return Change{}, fmt.Errorf("%w: unknown severity %q", errRefused, sev)
	}
	if !ev.Cause.IsZero() && !IsPerson(ev.Cause) {
		// A token or a client address is never a cause: only a person can acknowledge (decision 0051).
		return Change{}, fmt.Errorf("%w: the cause of an alert is a person or an operator", errRefused)
	}
	at := ev.At
	if at.IsZero() {
		at = a.now()
	}
	r := raise{a: a, aw: w.Alerts(), w: w, ev: ev, sev: sev, scope: scopeOf(ev.Kind, ev.Subject), now: at.UTC()}
	r.subject = ev.Subject.stored()
	if !k.folds(ev.Subject) {
		return r.insert(ctx, ev.Subject.key(ev.Kind, r.nodeKey(), false))
	}
	key := ev.Subject.key(ev.Kind, r.nodeKey(), false)
	cur, err := r.aw.Active(ctx, key)
	switch {
	case err == nil:
		return r.fold(ctx, cur)
	case !errors.Is(err, store.ErrNotFound):
		return Change{}, err
	}
	sumKey := Subject{Mirror: ev.Subject.Mirror}.key(ev.Kind, r.nodeKey(), true)
	n, err := r.aw.CountActive(ctx, ev.Kind, r.subject.Mirror, sumKey)
	if err != nil {
		return Change{}, err
	}
	if n < MaxActive {
		return r.insert(ctx, key)
	}
	r.subject = Subject{Mirror: ev.Subject.Mirror}.stored()
	cur, err = r.aw.Active(ctx, sumKey)
	switch {
	case err == nil:
		return r.fold(ctx, cur)
	case errors.Is(err, store.ErrNotFound):
		return r.insert(ctx, sumKey)
	}
	return Change{}, err
}

// raise is one raise in the transaction of w.
type raise struct {
	a       *Alerts
	aw      *store.AlertWriter
	w       *store.AuditWriter
	ev      Event
	subject Subject
	sev     Severity
	scope   Scope
	now     time.Time
}

// nodeKey is the node that goes into the key: a node alert of each node is an alert of its own.
func (r *raise) nodeKey() string {
	if r.scope == NodeScope {
		return r.a.node
	}
	return ""
}

func (r *raise) insert(ctx context.Context, key [32]byte) (Change, error) {
	row := store.Alert{ID: newID(), Kind: r.ev.Kind, Severity: string(r.sev), Scope: string(r.scope),
		Node: r.a.node, SubjectKey: key, Subject: r.subject.encode(), RaisedAt: r.now, LastSeenAt: r.now}
	if e := r.ev.Entry; e != nil {
		row.RaiseEntryNode, row.RaiseEntrySeq = e.Node, e.Seq
	}
	if err := r.aw.Insert(ctx, row); err != nil {
		return Change{}, err
	}
	if err := r.record(ctx, row.ID); err != nil {
		return Change{}, err
	}
	c := Change{ID: row.ID, Kind: r.ev.Kind, Severity: r.sev, what: changeRaised}
	if err := r.a.entry(ctx, r.w, audit.AlertRaise, c, r.subject); err != nil {
		return Change{}, err
	}
	return c, nil
}

// fold counts the event in the active alert cur; a higher severity raises it, with an alert.raise entry.
func (r *raise) fold(ctx context.Context, cur store.Alert) (Change, error) {
	sev := Severity(cur.Severity)
	up := r.sev.rank() > sev.rank()
	if up {
		sev = r.sev
	}
	// An event held in memory can be older than the last one seen.
	if err := r.aw.Seen(ctx, cur.ID, later(r.now, cur.LastSeenAt), string(sev)); err != nil {
		return Change{}, err
	}
	if err := r.record(ctx, cur.ID); err != nil {
		return Change{}, err
	}
	c := Change{ID: cur.ID, Kind: cur.Kind, Severity: sev, what: changeFolded}
	if !up {
		return c, nil
	}
	c.what = changeSeverity
	return c, r.a.entry(ctx, r.w, audit.AlertRaise, c, readable(cur.Subject))
}

// record links the entry of the event, while the alert links fewer than 100, and its cause.
func (r *raise) record(ctx context.Context, id string) error {
	if e := r.ev.Entry; e != nil {
		if _, err := r.aw.Link(ctx, id, store.AlertRef{Node: e.Node, Seq: e.Seq}); err != nil {
			return err
		}
	}
	if !r.ev.Cause.IsZero() {
		return r.aw.AddCause(ctx, id, r.ev.Cause.String())
	}
	return nil
}

// entry appends the audit log entry kind of the change c by mirror itself.
func (a *Alerts) entry(ctx context.Context, w *store.AuditWriter, kind audit.Kind, c Change, subject Subject) error {
	_, err := a.log.Append(ctx, w, audit.Event{Time: a.now().UTC(), Kind: kind, Actor: audit.System,
		Notes: []audit.Note{{Name: "alert", Value: c.ID}, {Name: "kind", Value: c.Kind},
			{Name: "severity", Value: string(c.Severity)}, {Name: "subject", Value: string(subject.encode())}}})
	return err
}

// ClearIn clears the active alert of kind and subject in the transaction of w; the caller commits and then calls Log
// with the change. With no such alert it changes nothing, unless a summary alert of the kind and mirror is active
// and counts no other active alert: the clear then ends the summary, as it would end the alert it counted.
func (a *Alerts) ClearIn(ctx context.Context, w *store.AuditWriter, kind string, subject Subject) (Change, error) {
	return a.clearAt(ctx, w, kind, subject, a.now().UTC())
}

// clearAt is ClearIn for a clear at the time at.
func (a *Alerts) clearAt(ctx context.Context, w *store.AuditWriter, kind string, subject Subject, at time.Time) (Change,
	error) {
	k, ok := kinds[kind]
	switch {
	case !ok:
		return Change{}, fmt.Errorf("%w: unknown kind %q", errRefused, kind)
	case k.ack:
		return Change{}, fmt.Errorf("%w: an alert %s ends only with an acknowledgment", errRefused, kind)
	}
	nodeKey := ""
	if scopeOf(kind, subject) == NodeScope {
		nodeKey = a.node
	}
	aw := w.Alerts()
	cur, err := aw.Active(ctx, subject.key(kind, nodeKey, false))
	switch {
	case err == nil:
		return a.end(ctx, w, cur, at)
	case !errors.Is(err, store.ErrNotFound):
		return Change{}, err
	}
	sumKey := Subject{Mirror: subject.Mirror}.key(kind, nodeKey, true)
	if cur, err = aw.Active(ctx, sumKey); err != nil {
		return Change{}, ignoreNotFound(err)
	}
	n, err := aw.CountActive(ctx, kind, subject.stored().Mirror, sumKey)
	if err != nil || n > 0 {
		return Change{}, err
	}
	return a.end(ctx, w, cur, at)
}

// ClearExcept clears every active alert of kind on this node, or of the cluster for a cluster kind, whose subject is
// not one of keep, in a transaction of its own, and logs each clear. A summary alert stays while keep names its
// mirror.
func (a *Alerts) ClearExcept(ctx context.Context, kind string, keep []Subject) error {
	k, ok := kinds[kind]
	if !ok || k.ack {
		return fmt.Errorf("alerts: no clear of the kind %q", kind)
	}
	var changes []Change
	err := a.st.WriteAgreed(ctx, func(ag *store.Agreed) error {
		changes = changes[:0]
		w := ag.AuditLog()
		active, err := w.Alerts().ActiveOfKind(ctx, kind)
		if err != nil {
			return err
		}
		kept := map[[32]byte]bool{}
		for _, s := range keep {
			nodeKey := ""
			if scopeOf(kind, s) == NodeScope {
				nodeKey = a.node
			}
			kept[s.key(kind, nodeKey, false)] = true
			kept[Subject{Mirror: s.Mirror}.key(kind, nodeKey, true)] = true
		}
		for _, cur := range active {
			if kept[cur.SubjectKey] || cur.Scope == string(NodeScope) && cur.Node != a.node {
				continue
			}
			c, err := a.end(ctx, w, cur, a.now().UTC())
			if err != nil {
				return err
			}
			changes = append(changes, c)
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.Log(changes...)
	return nil
}

// end clears the active alert cur at the time at with its alert.clear entry. A clear held in memory can be older
// than the last event of the alert; it then ends the alert at that event.
func (a *Alerts) end(ctx context.Context, w *store.AuditWriter, cur store.Alert, at time.Time) (Change, error) {
	if err := w.Alerts().End(ctx, cur.ID, store.AlertCleared, later(at, cur.LastSeenAt), "", ""); err != nil {
		return Change{}, err
	}
	c := Change{ID: cur.ID, Kind: cur.Kind, Severity: Severity(cur.Severity), what: changeCleared}
	if err := a.entry(ctx, w, audit.AlertClear, c, readable(cur.Subject)); err != nil {
		return Change{}, err
	}
	return c, nil
}

// later returns the later of t and u.
func later(t, u time.Time) time.Time {
	if u.After(t) {
		return u
	}
	return t
}

func ignoreNotFound(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

// newID returns 12 random bytes in hex. crypto/rand.Read never returns an error (https://pkg.go.dev/crypto/rand#Read).
func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
