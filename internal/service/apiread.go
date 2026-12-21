// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The states of a token in the API (TokenState of api/openapi.yaml). A revocation wins over every other state.
const (
	TokenActive  = "active"
	TokenRotated = "rotated"
	TokenExpired = "expired"
	TokenRevoked = "revoked"
)

// UserRef names a user by id and name.
type UserRef struct {
	ID   int64
	Name string
}

// TokenView is a token as the API shows it: never its value and never the hash of its secret.
type TokenView struct {
	ID, Name, Kind string
	// Owner is nil for a machine token.
	Owner       *UserRef
	Scopes      []string
	Mirrors     []string
	CreatedBy   string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	RevokedAt   time.Time
	RotatedFrom string
	ReplacedBy  string
	GraceUntil  time.Time
	State       string
}

// ViewToken returns t as the API shows it at now; owner names the owner of a personal token.
func ViewToken(t store.Token, owner *UserRef, now time.Time) TokenView {
	v := TokenView{ID: t.ID, Name: t.Name, Kind: t.Kind, Owner: owner, Scopes: t.Scopes, Mirrors: t.Mirrors,
		CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, RevokedAt: t.RevokedAt,
		RotatedFrom: t.RotatedFrom, ReplacedBy: t.ReplacedBy, GraceUntil: t.GraceUntil}
	switch {
	case !t.RevokedAt.IsZero():
		v.State = TokenRevoked
	case !now.Before(t.ExpiresAt):
		v.State = TokenExpired
	case t.ReplacedBy != "":
		v.State = TokenRotated
	default:
		v.State = TokenActive
	}
	return v
}

// Me is the token of a request and the role its owner has now; Role is empty for a machine token.
type Me struct {
	Token TokenView
	Role  string
}

// Me returns the token that calls (getMe). Any valid API token may read it, and it reads only itself.
func (a *API) Me(ctx context.Context, who APICaller) (Me, error) {
	if err := a.Require(who); err != nil {
		return Me{}, err
	}
	t, err := a.st.Token(ctx, who.TokenID())
	if err != nil {
		return Me{}, a.readFailed("the token", err)
	}
	var m Me
	var owner *UserRef
	if p, ok := who.actor.Person(); ok {
		owner = &UserRef{ID: p.ID, Name: p.Name}
		m.Role = string(p.Role)
	}
	m.Token = ViewToken(t, owner, a.now())
	return m, nil
}

// CACertificate returns the CA certificate of mirror in PEM (getCaCertificate). It is public: the certificate is
// no secret, and a client needs it before it trusts the port.
func (a *API) CACertificate() ([]byte, error) {
	if len(a.caCert) == 0 {
		a.logger.Error("the API has no CA certificate to serve")
		return nil, NewProblem(ProblemInternal, "mirror has no CA certificate to serve; the log of the node has "+
			"the details")
	}
	return a.caCert, nil
}

// The checks of the status endpoint, in the order of docs/concepts/12-alerts-and-metrics.md, "The status endpoint".
var statusChecks = alerts.Checks

// Check is one check of the status endpoint.
type Check struct {
	Name, State string
	Since       time.Time
	Message     string
}

// Status is the answer of the status endpoint for the node that answers.
type Status struct {
	Node, Version string
	Time          time.Time
	Ready         bool
	Checks        []Check
	// Alerts are the active alerts: the cluster alerts and the node alerts of this node, the most severe first.
	Alerts    []AlertView
	Truncated bool
}

// AlertView is an alert as a token reads it: never who acknowledged or the note.
type AlertView = alerts.View

// AlertSubject is what an alert is about.
type AlertSubject = alerts.Subject

// maxStatusAlerts is the most alerts of the status (docs/concepts/12-alerts-and-metrics.md, "The status endpoint").
const maxStatusAlerts = 500

// msgCheckOff is the message of a check without an active alert. mirror does not yet raise every alert kind of a
// check, so a check without an alert reports off, never ok: a monitoring system must not read silence as health.
const msgCheckOff = "this version of mirror does not run the check yet"

// Status returns the detailed health of this node (getStatus), with the limits of the status endpoint on top of
// the token rate: per token 2 calls at the same time and 12 per minute.
func (a *API) Status(ctx context.Context, who APICaller) (Status, error) {
	if err := a.Require(who, "status.read"); err != nil {
		return Status{}, err
	}
	// A token counts by its id, the person of a web UI session by the user.
	key := who.TokenID()
	if key == "" {
		key = who.AuditActor().String()
	}
	if wait := a.statusRate.take(key, 1, a.now()); wait > 0 {
		return Status{}, &Problem{Code: ProblemRateLimited, RetryAfter: wait,
			Detail: "the status was asked for more than 12 times in a minute with this token or login; wait and ask again"}
	}
	if !a.statusGate.enter(key) {
		return Status{}, &Problem{Code: ProblemRateLimited, RetryAfter: 1,
			Detail: "this token or login has 2 status requests running; wait for one to end"}
	}
	defer a.statusGate.leave(key)
	if err := ctx.Err(); err != nil {
		return Status{}, err
	}
	s := Status{Node: a.node, Version: a.version, Time: a.now().UTC(), Ready: a.ready(), Alerts: []AlertView{}}
	states := map[string]alerts.CheckState{}
	if a.alerts != nil {
		var err error
		if s.Alerts, s.Truncated, err = a.alerts.Active(ctx, maxStatusAlerts); err != nil {
			return Status{}, a.readFailed("the alerts", err)
		}
		if states, err = a.alerts.CheckStates(ctx); err != nil {
			return Status{}, a.readFailed("the alerts", err)
		}
	}
	for _, name := range statusChecks {
		s.Checks = append(s.Checks, a.checkOf(name, states[name]))
	}
	return s, nil
}

// checkOf returns the check name in the state st: the severity of its most severe active alert, since the newest
// raise among them, with a message that counts them and names their kinds. Without an active alert it is off,
// since the end of its last alert or the start of the node, whichever is later.
func (a *API) checkOf(name string, st alerts.CheckState) Check {
	if st.Count == 0 {
		since := a.started
		if st.Since.After(since) {
			since = st.Since
		}
		return Check{Name: name, State: "off", Since: since, Message: msgCheckOff}
	}
	c := Check{Name: name, State: string(st.Severity), Since: st.Since}
	c.Message = strconv.Itoa(st.Count) + " alert"
	if st.Count != 1 {
		c.Message += "s"
	}
	c.Message += ": " + strings.Join(st.Kinds, ", ")
	return c
}

// AlertListParams are the query parameters of listAlerts.
var AlertListParams = []string{"state", "kind", "since", "until", "limit", "cursor"}

// maxAlertPage is the page size of listAlerts (docs/concepts/08-api.md, "Lists").
const maxAlertPage = 100

var alertKindPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// ListAlerts returns one page of the alerts, also the ones that ended, the newest first (listAlerts). It needs
// status.read; it never shows who acknowledged or the note.
func (a *API) ListAlerts(ctx context.Context, who APICaller, q Query) (Page[AlertView], error) {
	if err := a.Require(who, "status.read"); err != nil {
		return Page[AlertView]{}, err
	}
	var f alerts.Filter
	var err error
	if f.State, err = q.Enum("state", "", store.AlertActive, store.AlertAcknowledged, store.AlertCleared); err != nil {
		return Page[AlertView]{}, err
	}
	if f.Kind, err = q.Text("kind", 64, alertKindPattern); err != nil {
		return Page[AlertView]{}, err
	}
	if f.Since, err = q.Time("since"); err != nil {
		return Page[AlertView]{}, err
	}
	if f.Until, err = q.Time("until"); err != nil {
		return Page[AlertView]{}, err
	}
	p, err := q.Page(maxAlertPage, strings.Join([]string{"alerts", f.State, f.Kind,
		f.Since.Format(time.RFC3339Nano), f.Until.Format(time.RFC3339Nano)}, "\n"))
	if err != nil {
		return Page[AlertView]{}, err
	}
	var c alerts.Cursor
	if p.After.set {
		micros, err := strconv.ParseInt(p.After.key, 10, 64)
		if err != nil || !alerts.ValidID(p.After.id) {
			return Page[AlertView]{}, errCursor
		}
		c = alerts.Cursor{RaisedAt: time.UnixMicro(micros).UTC(), ID: p.After.id}
	}
	out := Page[AlertView]{Items: []AlertView{}}
	if a.alerts == nil {
		return out, nil
	}
	items, more, err := a.alerts.List(ctx, f, c, p.Limit)
	if err != nil {
		return Page[AlertView]{}, a.readFailed("the alerts", err)
	}
	out.Items = items
	if more && len(items) > 0 {
		last := alerts.CursorOf(items[len(items)-1])
		out.Next = encodeCursor(p.binding, strconv.FormatInt(last.RaisedAt.UnixMicro(), 10), last.ID)
	}
	return out, nil
}

// GetAlert returns one alert (getAlert). It needs status.read; it never shows who acknowledged or the note.
func (a *API) GetAlert(ctx context.Context, who APICaller, id string) (AlertView, error) {
	if err := a.Require(who, "status.read"); err != nil {
		return AlertView{}, err
	}
	if a.alerts == nil {
		return AlertView{}, NewProblem(ProblemNotFound, "the alert does not exist")
	}
	v, err := a.alerts.Get(ctx, id)
	if errors.Is(err, alerts.ErrNotFound) {
		return AlertView{}, NewProblem(ProblemNotFound, "the alert does not exist")
	}
	if err != nil {
		return AlertView{}, a.readFailed("the alert", err)
	}
	return v, nil
}

// readFailed logs a failed read with a fixed text and returns the problem for the caller: not-found for a row
// that is not there, internal otherwise.
func (a *API) readFailed(what string, err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return NewProblem(ProblemNotFound, what+" does not exist")
	}
	a.logger.Error("an API read failed", "what", what, "cause", "database read")
	return NewProblem(ProblemInternal, "mirror cannot read "+what+" now; the log of the node has the details")
}
