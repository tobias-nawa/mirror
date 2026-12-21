// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The frame of the API for the packages of operations below internal/service, such as internal/service/exemptions
// (docs/concepts/06-architecture.md, "Layer rules"). They check the caller, run a change with its audit log entry
// in one transaction, and answer with the problems of this package, as the operations here do.

// Decider decides a version from what the node stored, without asking the upstream. *Core is one.
type Decider interface {
	StoredDecision(ctx context.Context, mirror, pkg, version string) (policy.Decision, error)
}

// ErrNoMirror is a decision for a mirror that the config does not hold.
var ErrNoMirror = errors.New("no mirror of this name")

// StoredDecision decides the version of pkg on the mirror as a package request would, from the facts the node
// stored: the policy with the entries and exemptions of the database, the pinned publish time of the version, and
// the feed. It asks no upstream, so a fact that only the upstream metadata holds, such as an install script, is
// not known; the checks of such facts come before the exemption (docs/concepts/04-policy-model.md) and run again on
// every package request. A version mirror never saw has no publish time and decides as publish-time-missing.
func (c *Core) StoredDecision(ctx context.Context, mirror, pkg, version string) (policy.Decision, error) {
	m := c.state.Load().mirrors[mirror]
	if m == nil {
		return policy.Decision{}, ErrNoMirror
	}
	now := c.now().UTC()
	pol, err := c.policyOf(ctx, m)
	if err != nil {
		return policy.Decision{}, err
	}
	published, err := c.st.PublishTime(ctx, store.PublishKey{Type: m.typ, Package: pkg, Version: version})
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return policy.Decision{}, fmt.Errorf("read the publish time: %w", err)
	}
	feed, err := c.feed.Lookup(ctx, m.typ, pkg, version)
	if err != nil {
		// As on a package request: an unknown feed state blocks with feed-unavailable.
		feed = policy.Feed{}
	}
	return policy.Decide(policy.Input{Now: now, Confirmation: confirmation(), Policy: pol, Feed: feed,
		Version: policy.Version{Package: pkg, Version: version, Published: published.Published,
			PublishedKnown: !published.Published.IsZero(), Hash: policy.HashFirstSeen}}), nil
}

// Change runs fn as one change of agreed state with its audit log entry (see change).
func (a *API) Change(ctx context.Context, fn func(*store.Agreed) error) error {
	return a.change(ctx, fn)
}

// ReadFailed is the problem of a failed read: not-found for a row that is not there, internal otherwise.
func (a *API) ReadFailed(what string, err error) error { return a.readFailed(what, err) }

// Now is the time of the call, in UTC.
func (a *API) Now() time.Time { return a.now().UTC() }

// Settings returns the settings in force.
func (a *API) Settings() *config.Settings { return a.settings.Load() }

// Store returns the database.
func (a *API) Store() *store.Store { return a.st }

// Logger returns the logger of the API.
func (a *API) Logger() *slog.Logger { return a.logger }

// Decide decides a version from the stored facts; without a Decider every version is policy-unavailable.
func (a *API) Decide(ctx context.Context, mirror, pkg, version string) (policy.Decision, error) {
	if a.decider == nil {
		return policy.Decision{Action: policy.ActionBlock, Code: policy.CodePolicyUnavailable}, nil
	}
	return a.decider.StoredDecision(ctx, mirror, pkg, version)
}

// AppendAudit appends ev in the transaction of a change, as who on the port of the call, at the time of the call.
func (a *API) AppendAudit(ctx context.Context, tx *store.Agreed, who APICaller, ev audit.Event) error {
	ev.Time, ev.Actor, ev.Address = a.now().UTC(), audit.Token(who.TokenID()), clientAddress(ctx)
	ev.Port = audit.AdminPort
	if who.port == UserAPIPort {
		ev.Port = audit.UserPort
	}
	_, err := a.log.Append(ctx, tx.AuditLog(), ev)
	return err
}

// Person returns the user behind the token of who: the owner of a personal token, or the user who created a machine
// token. A machine token created on the command line belongs to no user; it gets forbidden.
func (a *API) Person(ctx context.Context, who APICaller) (id int64, name string, err error) {
	t, ok := who.actor.Token()
	switch {
	case !ok:
		return 0, "", NewProblem(ProblemForbidden, "the caller was not checked by the API")
	case t.Owner != nil:
		return t.Owner.ID, t.Owner.Name, nil
	}
	row, err := a.st.Token(ctx, t.ID)
	if err != nil {
		return 0, "", a.readFailed("the token", err)
	}
	idText, found := strings.CutPrefix(row.CreatedBy, "user:")
	if id, err = strconv.ParseInt(idText, 10, 64); !found || err != nil {
		return 0, "", NewProblem(ProblemForbidden, "this machine token was created on the command line and belongs "+
			"to no user; use a token of a user")
	}
	names, err := a.UserNames(ctx)
	if err != nil {
		return 0, "", err
	}
	return id, names[id], nil
}

// UserNames returns the name of every user by id.
func (a *API) UserNames(ctx context.Context) (map[int64]string, error) {
	users, err := a.st.Users(ctx)
	if err != nil {
		return nil, a.readFailed("the users", err)
	}
	out := make(map[int64]string, len(users))
	for _, u := range users {
		out[u.ID] = u.Name
	}
	return out, nil
}

// Invalid is an invalid-request problem that names the field or the query parameter.
func Invalid(field, msg string) *Problem { return invalid(field, msg) }

// IfMatch reads the If-Match headers of a change: exactly one strong ETag.
func IfMatch(values []string) (string, error) { return ifMatch(values) }

// MirrorNamePattern is the form of a mirror name in a query.
var MirrorNamePattern = mirrorNamePattern

// IDPattern is the form of an id in a path.
var IDPattern = regexp.MustCompile(jobIDPattern.String())

// MaxNameFilter is the longest package name a list filters by.
const MaxNameFilter = maxPrefix

// SortKey is the sort key of an item of a list: a name, cut to what a cursor holds, or a time.
func SortKey(name string, t time.Time) string {
	if !t.IsZero() {
		return sortKeyTime(t)
	}
	return sortKeyText(name)
}

// SortKeyNumber is the sort key of a number that is never negative, such as an id.
func SortKeyNumber(n int64) string { return sortKeyInt(n) }

// SortOf splits a sort parameter into the field and whether the order is descending.
func SortOf(s string) (field string, desc bool) { return sortOf(s) }

// Keep reports whether v passes a filter; an empty filter passes everything.
func Keep(filter, v string) bool { return keep(filter, v) }

// Sorted is an item of a list with its sort key and its id.
type Sorted[T any] struct {
	Key, ID string
	Item    T
}

// PageOf returns the page p of items, sorted by key and then by id.
func PageOf[T any](a *API, items []Sorted[T], desc bool, p PageRequest) (Page[T], error) {
	all := make([]sortable[T], len(items))
	for i, s := range items {
		all[i] = sortable[T]{key: s.Key, id: s.ID, item: s.Item}
	}
	return listPage(a, all, desc, p)
}
