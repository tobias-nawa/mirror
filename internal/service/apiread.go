// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"time"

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
var statusChecks = []string{"serving", "integrity", "access", "feed", "upstreams", "storage", "database",
	"certificates", "update", "cluster"}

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
	// Alerts are the active alerts; this version keeps no alert state, so the list is empty.
	Alerts    []struct{}
	Truncated bool
}

// msgCheckOff is the message of a check that does not run. The alert state of docs/concepts/12-alerts-and-metrics.md
// is not built, so no check runs and none reports ok: a monitoring system must not read silence as health.
const msgCheckOff = "this version of mirror does not run the check yet"

// Status returns the detailed health of this node (getStatus), with the limits of the status endpoint on top of
// the token rate: per token 2 calls at the same time and 12 per minute.
func (a *API) Status(ctx context.Context, who APICaller) (Status, error) {
	if err := a.Require(who, "status.read"); err != nil {
		return Status{}, err
	}
	key := who.TokenID()
	if wait := a.statusRate.take(key, 1, a.now()); wait > 0 {
		return Status{}, &Problem{Code: ProblemRateLimited, RetryAfter: wait,
			Detail: "this token asked for the status more than 12 times in a minute; wait and ask again"}
	}
	if !a.statusGate.enter(key) {
		return Status{}, &Problem{Code: ProblemRateLimited, RetryAfter: 1,
			Detail: "this token has 2 status requests running; wait for one to end"}
	}
	defer a.statusGate.leave(key)
	if err := ctx.Err(); err != nil {
		return Status{}, err
	}
	s := Status{Node: a.node, Version: a.version, Time: a.now().UTC(), Ready: a.ready(), Alerts: []struct{}{}}
	for _, name := range statusChecks {
		s.Checks = append(s.Checks, Check{Name: name, State: "off", Since: a.started, Message: msgCheckOff})
	}
	return s, nil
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
