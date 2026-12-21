// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/safetext"
	"github.com/tobias-nawa/mirror/internal/store"
)

// MaxNote is the most bytes of the note of an acknowledgment (decision 0051).
const MaxNote = 1000

// MaxAcknowledge is the most alerts one acknowledgment covers. Starting value: one page of the admin web UI, and a
// bound on the work of one call.
const MaxAcknowledge = 100

// The reasons an alert is not acknowledged. The error of each refused alert wraps one of them.
var (
	ErrNotFound = errors.New("no alert has this id")
	ErrEnded    = errors.New("the alert ended already")
	// ErrMeasured refuses an alert of a measured state: it ends when the state ends.
	ErrMeasured = errors.New("the alert ends when its condition ends and cannot be acknowledged")
	// ErrOwnAction refuses the principal whose own action caused an event of the alert.
	ErrOwnAction = errors.New("an event of the alert was caused by your own action; another person acknowledges it")
	// ErrNote refuses the whole acknowledgment: a note is required, at most MaxNote bytes, with the checks of a
	// reason in the audit log.
	ErrNote = errors.New("the note of an acknowledgment is required: what you checked, at most 1000 bytes of " +
		"plain text without a token")
)

// Acknowledger is a person who acknowledges: a security admin or an admin logged in to the admin web UI, or the
// operator of the host on the local socket. No constructor takes a token, so a token never acknowledges (decision
// 0051).
type Acknowledger struct {
	actor audit.Actor
	port  audit.Port
	addr  netip.Addr
	notes []audit.Note
}

// The roles that may acknowledge (docs/concepts/05-roles-and-auth.md).
var ackRoles = []string{"security-admin", "admin"}

// Person is the user id, with the role role, logged in to the admin web UI from addr. It refuses any other role.
func Person(id int64, role string, addr netip.Addr) (Acknowledger, error) {
	actor := audit.User(id)
	switch {
	case actor.IsZero():
		return Acknowledger{}, errors.New("alerts: a person has a user id from 1")
	case !slices.Contains(ackRoles, role):
		return Acknowledger{}, errors.New("alerts: only a security admin or an admin acknowledges an alert")
	case !addr.IsValid():
		return Acknowledger{}, errors.New("alerts: an acknowledgment in the admin web UI needs the client address")
	}
	return Acknowledger{actor: actor, port: audit.AdminPort, addr: addr}, nil
}

// Operator is the operator of the host on the local socket, named by the operating system account as audit.Local
// names it. notes name the origin of the call: the process id and the user id or SID.
func Operator(name, id string, notes []audit.Note) (Acknowledger, error) {
	actor := audit.Local(name, id)
	if id == "" || actor.IsZero() {
		return Acknowledger{}, errors.New("alerts: an operator is named by the id of the account")
	}
	return Acknowledger{actor: actor, port: audit.LocalSocket, notes: slices.Clone(notes)}, nil
}

// Outcome is the result of the acknowledgment of one alert: Err is nil when it was acknowledged.
type Outcome struct {
	ID  string
	Err error
}

// Acknowledge acknowledges each alert of ids by by, with one note for all, in one transaction. Each acknowledged
// alert gets its own alert.acknowledge entry; an alert that a rule refuses is named with its reason in the
// outcomes while the others are acknowledged. An acknowledgment lifts nothing: a blocked version stays blocked.
func (a *Alerts) Acknowledge(ctx context.Context, by Acknowledger, ids []string, note string) ([]Outcome, error) {
	switch {
	case !IsPerson(by.actor):
		return nil, errors.New("alerts: an acknowledgment needs a person or the operator of the host, never a token")
	case len(ids) == 0 || len(ids) > MaxAcknowledge:
		return nil, fmt.Errorf("alerts: an acknowledgment covers 1 to %d alerts", MaxAcknowledge)
	case strings.TrimSpace(note) == "" || safetext.Check(note, MaxNote) != nil:
		return nil, ErrNote
	}
	var out []Outcome
	var changes []Change
	err := a.st.WriteAgreed(ctx, func(ag *store.Agreed) error {
		out, changes = out[:0], changes[:0]
		w := ag.AuditLog()
		for _, id := range ids {
			c, err := a.acknowledge(ctx, w, by, id, note)
			var refused refusal
			switch {
			case errors.As(err, &refused):
				out = append(out, Outcome{ID: id, Err: refused.err})
				continue
			case err != nil:
				return err
			}
			out = append(out, Outcome{ID: id})
			changes = append(changes, c)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	a.Log(changes...)
	return out, nil
}

// IsPerson reports whether actor is a user of mirror or an operator of the host: never a token, a client address,
// or mirror itself.
func IsPerson(actor audit.Actor) bool {
	s := actor.String()
	return strings.HasPrefix(s, "user:") || strings.HasPrefix(s, "local:")
}

// refusal is an alert that a rule refuses; the others of the call go on.
type refusal struct{ err error }

func (r refusal) Error() string { return r.err.Error() }

func (a *Alerts) acknowledge(ctx context.Context, w *store.AuditWriter, by Acknowledger, id, note string) (Change,
	error) {
	aw := w.Alerts()
	cur, err := aw.Alert(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return Change{}, refusal{ErrNotFound}
	case err != nil:
		return Change{}, err
	case cur.State != store.AlertActive:
		return Change{}, refusal{ErrEnded}
	case !NeedsAck(cur.Kind):
		return Change{}, refusal{ErrMeasured}
	}
	causes, err := aw.Causes(ctx, id)
	if err != nil {
		return Change{}, err
	}
	if slices.Contains(causes, by.actor.String()) {
		return Change{}, refusal{ErrOwnAction}
	}
	now := a.now().UTC()
	if err := aw.End(ctx, id, store.AlertAcknowledged, now, by.actor.String(), note); err != nil {
		return Change{}, err
	}
	notes := append(slices.Clone(by.notes), audit.Note{Name: "alert", Value: id},
		audit.Note{Name: "kind", Value: cur.Kind})
	_, err = a.log.Append(ctx, w, audit.Event{Time: now, Kind: audit.AlertAcknowledge, Actor: by.actor, Port: by.port,
		Address: by.addr, Reason: note, Notes: notes})
	if err != nil {
		return Change{}, err
	}
	return Change{ID: id, Kind: cur.Kind, Severity: Severity(cur.Severity), what: changeAcknowledged}, nil
}
