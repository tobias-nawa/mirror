// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service/entries"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The frame of the API for the packages of operations below internal/service, such as internal/service/exemptions
// (docs/concepts/06-architecture.md, "Layer rules"). They check the caller, run a change with its audit log entry
// in one transaction, and answer with the problems of this package, as the operations here do.

// Decider decides a version from what the node stored, without asking the upstream. *Core is one.
type Decider interface {
	// StoredDecision decides the version of the package pkg, in the normal form of its type, that the client named
	// raw; the store keeps names as the adapter writes them, so both are looked up.
	StoredDecision(ctx context.Context, mirror, pkg, raw, version string) (policy.Decision, error)
}

// ErrNoMirror is a decision for a mirror that the config does not hold.
var ErrNoMirror = errors.New("no mirror of this name")

// ErrNotSeen is a decision for a version that mirror never read: it holds no publish time and no hash record of it.
var ErrNotSeen = errors.New("mirror holds no record of this version")

// StoredDecision decides the version of pkg on the mirror as a package request would, from the facts the node
// stored: the policy with the entries and exemptions of the database, the publish time of the version, and the feed.
// It asks no upstream, so a fact that only the upstream metadata holds, such as an install script, is not known;
// the checks of such facts come before the exemption (docs/concepts/04-policy-model.md) and run again on every
// package request. A version that the node holds no publish time and no hash record of gets ErrNotSeen.
func (c *Core) StoredDecision(ctx context.Context, mirror, pkg, raw, version string) (policy.Decision, error) {
	m := c.state.Load().mirrors[mirror]
	if m == nil {
		return policy.Decision{}, ErrNoMirror
	}
	now := c.now().UTC()
	pol, err := c.policyOf(ctx, m)
	if err != nil {
		return policy.Decision{}, err
	}
	published, err := c.seenAt(ctx, m.typ, version, pkg, raw)
	if err != nil {
		return policy.Decision{}, err
	}
	feed, err := c.feed.Lookup(ctx, m.typ, pkg, version)
	if err != nil {
		// As on a package request: an unknown feed state blocks with feed-unavailable.
		feed = policy.Feed{}
	}
	return policy.Decide(policy.Input{Now: now, Confirmation: confirmation(), Policy: pol, Feed: feed,
		Version: policy.Version{Package: pkg, Version: version, Published: published,
			PublishedKnown: !published.IsZero(), Hash: policy.HashFirstSeen}}), nil
}

// seenAt returns the publish time the store holds of version, compared in the exact form of the package type, under
// any of names. The time of the whole version counts first; otherwise the latest time of a file, as Maven keeps one
// per file (a request decides each file by its own time, facts.go). A version with only a hash record has no time.
// None of either gives ErrNotSeen.
func (c *Core) seenAt(ctx context.Context, typ, version string, names ...string) (time.Time, error) {
	r, ok := entries.RulesOf(typ)
	if !ok {
		return time.Time{}, ErrNotSeen
	}
	want, err := r.ExactKey(version)
	if err != nil {
		return time.Time{}, ErrNotSeen
	}
	if names[0] == names[len(names)-1] {
		names = names[:1]
	}
	rows, err := c.st.SeenVersions(ctx, typ, names...)
	if err != nil {
		return time.Time{}, err
	}
	published, seen := publishedIn(rows, r.ExactKey, want)
	if !seen {
		// A version the upstream listed at a pull, with no time and no file stored, such as one blocked with
		// publish-time-missing.
		if seen, err = c.st.VersionSighted(ctx, typ, want, names...); err != nil {
			return time.Time{}, err
		}
	}
	if !seen {
		return time.Time{}, ErrNotSeen
	}
	return published, nil
}

// publishedIn returns the publish time of the version with the exact key want among rows, and whether rows hold it:
// the time of the whole version first, otherwise the latest time of a file.
func publishedIn(rows []store.SeenVersion, exactKey policy.VersionKey, want string) (time.Time, bool) {
	seen := false
	var whole, latest time.Time
	for _, v := range rows {
		if k, err := exactKey(v.Version); err != nil || k != want {
			continue
		}
		seen = true
		if v.File == "" {
			whole = v.Published
		} else if v.Published.After(latest) {
			latest = v.Published
		}
	}
	if !whole.IsZero() {
		return whole, seen
	}
	return latest, seen
}

// TokenUsers returns the users who created or rotated the token id or any token of its rotation chain. A request
// that one of them made with a machine token is their own as much as the creator's: each of them holds or held its
// secret.
func (a *API) TokenUsers(ctx context.Context, id string) (map[int64]bool, error) {
	users := map[int64]bool{}
	seen := map[string]bool{}
	// A chain is as long as the rotations of one token; the bound only guards against a loop in a broken database.
	for _, next := range []func(store.Token) string{
		func(t store.Token) string { return t.RotatedFrom },
		func(t store.Token) string { return t.ReplacedBy },
	} {
		for cur, n := id, 0; cur != "" && n < 1000; n++ {
			t, err := a.st.Token(ctx, cur)
			if errors.Is(err, store.ErrNotFound) {
				// A deleted token ends its chain: who created it is no longer known, and no one holds it.
				break
			}
			if err != nil {
				return nil, a.readFailed("the token", err)
			}
			if u, ok := strings.CutPrefix(t.CreatedBy, "user:"); ok && !seen[cur] {
				if uid, err := strconv.ParseInt(u, 10, 64); err == nil {
					users[uid] = true
				}
			}
			seen[cur] = true
			cur = next(t)
		}
	}
	return users, nil
}

// MachineToken returns the actor token:<id> of a machine token, and "" for a personal token: a machine token sees
// the requests it made, not those of the other tokens of its creator.
func (a *API) MachineToken(who APICaller) string {
	if t, ok := who.actor.Token(); ok && t.Owner == nil {
		return audit.Token(t.ID).String()
	}
	return ""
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
func (a *API) Decide(ctx context.Context, mirror, pkg, raw, version string) (policy.Decision, error) {
	if a.decider == nil {
		return policy.Decision{Action: policy.ActionBlock, Code: policy.CodePolicyUnavailable}, nil
	}
	return a.decider.StoredDecision(ctx, mirror, pkg, raw, version)
}

// AppendAudit appends ev in the transaction of a change, as who on the port of the call, at the time of the call.
// Changes that do not fit one entry go into several (audit.Log.AppendParts).
func (a *API) AppendAudit(ctx context.Context, tx *store.Agreed, who APICaller, ev audit.Event) error {
	return a.log.AppendParts(ctx, tx.AuditLog(), a.stamped(ctx, who, ev))
}

// AppendAuditEntry is AppendAudit in one entry that it returns, for an alert that links it.
func (a *API) AppendAuditEntry(ctx context.Context, tx *store.Agreed, who APICaller, ev audit.Event) (audit.Entry,
	error) {
	return a.log.Append(ctx, tx.AuditLog(), a.stamped(ctx, who, ev))
}

// stamped returns ev with the time, the actor, the address, and the port of the call of who.
func (a *API) stamped(ctx context.Context, who APICaller, ev audit.Event) audit.Event {
	if who.actor.IsLocal() {
		// The local socket has no client address; the notes of the call come before the facts of the entry.
		ev.Time, ev.Actor, ev.Port = a.now().UTC(), who.local, audit.LocalSocket
		ev.Notes = append(slices.Clone(who.notes), ev.Notes...)
		return ev
	}
	ev.Time, ev.Actor, ev.Address = a.now().UTC(), audit.Token(who.TokenID()), clientAddress(ctx)
	ev.Port = audit.AdminPort
	if who.port == UserAPIPort {
		ev.Port = audit.UserPort
	}
	return ev
}

// Alerts returns the alert state of the node, nil without one.
func (a *API) Alerts() *alerts.Alerts { return a.alerts }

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

// AppendAuditParts appends ev as AppendAudit does, split into several entries when its changes do not fit one.
func (a *API) AppendAuditParts(ctx context.Context, tx *store.Agreed, who APICaller, ev audit.Event) error {
	return a.log.AppendParts(ctx, tx.AuditLog(), a.stamped(ctx, who, ev))
}

// MaxEntries is the most entries of one list on one scope; tests make it small.
func (a *API) MaxEntries() int { return a.maxEntries }

// OpenedNotes returns the notes of the audit log entry of a setting that opens a strict default: the key first, then
// each fact that o has. A start, a reload, and a change through the admin API write the same notes.
func OpenedNotes(o config.Opened) []audit.Note {
	notes := []audit.Note{{Name: "key", Value: o.Key}}
	for _, n := range []audit.Note{{Name: "value", Value: o.Value}, {Name: "owner", Value: o.Owner}} {
		if n.Value != "" {
			notes = append(notes, n)
		}
	}
	if !o.Expires.IsZero() {
		notes = append(notes, audit.Note{Name: "expires", Value: o.Expires.UTC().Format(time.RFC3339)})
	}
	return notes
}

// AlertDefaultOpened is the alert of a setting in force that opens a strict default
// (docs/concepts/12-alerts-and-metrics.md).
const AlertDefaultOpened = "default-opened"

// OpenedSubject is the subject of the alert default-opened of o: the key, and the mirror, the package, and the
// version that it opens, or the port of a key tls.
func OpenedSubject(o config.Opened) alerts.Subject {
	s := alerts.Subject{Setting: o.Key, Mirror: o.Mirror, Package: o.Package, Version: o.Version}
	if port, ok := strings.CutSuffix(o.Key, ".tls"); ok && o.Mirror == "" {
		s.Port = port
	}
	return s
}

// AppendOpened writes, in the transaction tx, the setting.change entry of a setting that a change of who opens
// anew, with the notes that a reload writes for it, and raises the alert default-opened on that entry. The node logs
// the alert once the change is in force.
func (a *API) AppendOpened(ctx context.Context, tx *store.Agreed, who APICaller, o config.Opened) error {
	ev := audit.Event{Kind: audit.SettingChange, Mirror: o.Mirror, Package: o.Package, Version: o.Version,
		Reason: o.Reason, Notes: OpenedNotes(o)}
	ev.Time, ev.Actor, ev.Address, ev.Port = a.now().UTC(), audit.Token(who.TokenID()), clientAddress(ctx), audit.AdminPort
	e, err := a.log.Append(ctx, tx.AuditLog(), ev)
	if err != nil || a.alerts == nil {
		return err
	}
	_, err = a.alerts.RaiseIn(ctx, tx.AuditLog(), alerts.Event{Kind: AlertDefaultOpened, Subject: OpenedSubject(o),
		Entry: &e})
	return err
}

// ApplyMirrors runs a change of the mirrors of the database and puts it in force on this node, as one step that no
// reload and no other change of a mirror runs into. next builds the settings that the change leaves from the
// settings in force; when it fails, nothing changed. change writes the change with its audit log entry; when it
// fails, nothing is put in force. cmd/mirror builds the upstream clients and the mirrors of the core for next before
// change runs, so a change that is stored is also served.
type ApplyMirrors func(ctx context.Context, next func(cur *config.Settings) (*config.Settings, error),
	change func() error) error

// CheckUpstream sends the test request of the mirror name with the settings m to its upstream, through the
// SSRF-safe client of the mirror (docs/concepts/02-user-flows.md, flow 2). The error is a *Problem with the code
// upstream-unavailable or upstream-check-failed, and names no text of the upstream.
type CheckUpstream func(ctx context.Context, name string, m *config.Mirror) error

// ChangeMirrors runs a change of the mirrors of the database (see ApplyMirrors). Without the hook of cmd/mirror it
// changes the settings of the API only, one change at a time.
func (a *API) ChangeMirrors(ctx context.Context, next func(cur *config.Settings) (*config.Settings, error),
	change func() error) error {
	if a.applyMirrors != nil {
		return a.applyMirrors(ctx, next, change)
	}
	a.mirrorsMu.Lock()
	defer a.mirrorsMu.Unlock()
	s, err := next(a.settings.Load())
	if err != nil {
		return err
	}
	if err := change(); err != nil {
		return err
	}
	a.settings.Store(s)
	return nil
}

// errNoUpstreamCheck is the answer for a new upstream on a node without the test request.
var errNoUpstreamCheck = NewProblem(ProblemUpstreamUnavailable, "this node cannot send the test request to the "+
	"upstream, so nothing was saved; tell the operator")

// CheckMirrorUpstream sends the test request of a new or changed upstream (see CheckUpstream). An error that is no
// *Problem becomes upstream-unavailable with a fixed text: no text of the upstream reaches the caller.
func (a *API) CheckMirrorUpstream(ctx context.Context, name string, m *config.Mirror) error {
	if a.checkUpstream == nil {
		return errNoUpstreamCheck
	}
	err := a.checkUpstream(ctx, name, m)
	var p *Problem
	switch {
	case err == nil:
		return nil
	case errors.As(err, &p) && (p.Code == ProblemUpstreamUnavailable || p.Code == ProblemUpstreamCheckFailed):
		return p
	}
	return NewProblem(ProblemUpstreamUnavailable, "the test request to the upstream failed, so nothing was saved; "+
		"check the address and the private host, then try again")
}

// CACertificatePEM returns the CA certificate of mirror in PEM, or nil when the node has none, such as a node whose
// ports use the certificate of the operator.
func (a *API) CACertificatePEM() []byte { return a.caCert }

// UpstreamFetch is what this node knows of the fetches from the upstream of one mirror (UpstreamState of
// api/openapi.yaml): whether the last one was served, the time of the last one that was, and since when the
// fetches fail.
type UpstreamFetch struct {
	OK    bool
	Last  time.Time
	Since time.Time
}

// UpstreamHealth returns the fetches from the upstream of the mirror name, and false when this node sent none.
type UpstreamHealth func(name string) (UpstreamFetch, bool)

// UpstreamFetch returns the fetches from the upstream of the mirror name on this node (see UpstreamHealth).
func (a *API) UpstreamFetch(name string) (UpstreamFetch, bool) {
	if a.health == nil {
		return UpstreamFetch{}, false
	}
	return a.health(name)
}
