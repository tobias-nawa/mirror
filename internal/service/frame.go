// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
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
	seen := false
	var whole, latest time.Time
	for _, v := range rows {
		if k, err := r.ExactKey(v.Version); err != nil || k != want {
			continue
		}
		seen = true
		if v.File == "" {
			whole = v.Published
		} else if v.Published.After(latest) {
			latest = v.Published
		}
	}
	if !seen {
		// A version the upstream listed at a pull, with no time and no file stored, such as one blocked with
		// publish-time-missing.
		if seen, err = c.st.VersionSighted(ctx, typ, want, names...); err != nil {
			return time.Time{}, err
		}
	}
	switch {
	case !seen:
		return time.Time{}, ErrNotSeen
	case !whole.IsZero():
		return whole, nil
	}
	return latest, nil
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
func (a *API) AppendAudit(ctx context.Context, tx *store.Agreed, who APICaller, ev audit.Event) error {
	_, err := a.AppendAuditEntry(ctx, tx, who, ev)
	return err
}

// AppendAuditEntry is AppendAudit that returns the entry, for an alert that links it.
func (a *API) AppendAuditEntry(ctx context.Context, tx *store.Agreed, who APICaller, ev audit.Event) (audit.Entry,
	error) {
	ev.Time, ev.Actor, ev.Address = a.now().UTC(), audit.Token(who.TokenID()), clientAddress(ctx)
	ev.Port = audit.AdminPort
	if who.port == UserAPIPort {
		ev.Port = audit.UserPort
	}
	return a.log.Append(ctx, tx.AuditLog(), ev)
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

// Applier puts a change of the agreed state of the database that the settings read in force: the settings of
// updateSettings and the private namespaces (docs/concepts/07-configuration.md, "Which value wins"). cmd/mirror
// implements it with the reload path, so such a change takes effect without a restart, as a reload does.
type Applier interface {
	// Apply holds the lock of the reloads. It calls stored for the state the new settings are built from, loads
	// the config file of the node with it, and checks the result as a reload does. Then it calls write with the
	// settings in force and the new ones; write runs the change of the database. Once write returned nil, the new
	// settings are in force. A finding about the new settings is a *Refused; nothing changed then.
	Apply(ctx context.Context, stored func(ctx context.Context) (config.Stored, error),
		write func(old, next *config.Settings) error) error
	// Hold holds the lock of the reloads and calls fn with the settings in force, for a change that depends on
	// them without changing them, such as a pin that a mirror with cache.mode "off" refuses. No reload and no
	// Apply runs until fn returned.
	Hold(ctx context.Context, fn func(s *config.Settings) error) error
}

// Refused is a change of the settings that a check of the new settings refuses: a finding of the config reference,
// or a check of the reload. Msg says what to change and holds no path and no value of a secret.
type Refused struct {
	Msg string
}

func (r *Refused) Error() string { return r.Msg }

// errNoApplier is a change of the settings on a node that cannot put it in force.
var errNoApplier = NewProblem(ProblemInternal, "this node cannot put a change of the settings in force; nothing "+
	"changed")

// Apply runs a change of the settings or the private namespaces through the Applier (see Applier.Apply). A finding
// about the new settings gets invalid-request with its message; a problem of stored or write reaches the caller;
// any other failure is logged with a fixed text and nothing changed.
func (a *API) Apply(ctx context.Context, stored func(ctx context.Context) (config.Stored, error),
	write func(old, next *config.Settings) error) error {
	if a.applier == nil {
		return errNoApplier
	}
	return a.applied(a.applier.Apply(ctx, stored, write))
}

// Hold runs fn under the lock of the reloads with the settings in force (see Applier.Hold). A problem of fn reaches
// the caller; any other failure is logged with a fixed text.
func (a *API) Hold(ctx context.Context, fn func(s *config.Settings) error) error {
	if a.applier == nil {
		return errNoApplier
	}
	return a.applied(a.applier.Hold(ctx, fn))
}

// applied maps the error of an Applier to the answer of the API.
func (a *API) applied(err error) error {
	var p *Problem
	var r *Refused
	var list config.ErrorList
	var one *config.Error
	switch {
	case err == nil, errors.As(err, &p), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.As(err, &r):
		return InvalidBody(r.Msg)
	case errors.As(err, &list) && len(list) > 0:
		return InvalidBody(findingText(list))
	case errors.As(err, &one):
		return InvalidBody(one.Msg)
	}
	a.logger.Error("an API change of the settings failed", "cause", "apply")
	return NewProblem(ProblemInternal, "mirror cannot put the change in force now, and nothing changed; the log "+
		"of the node has the details")
}

// InvalidBody is an invalid-request about a request body as a whole, such as a change that the new settings refuse.
func InvalidBody(msg string) *Problem {
	return &Problem{Code: ProblemInvalidRequest, Detail: msg, Errors: []FieldError{{Pointer: "", Message: msg}}}
}

// findingText joins the messages of the findings without the name of the config file, which holds a path.
func findingText(list config.ErrorList) string {
	parts := make([]string, 0, len(list))
	for _, e := range list {
		parts = append(parts, e.Msg)
	}
	return strings.Join(parts, " ")
}

// StoredState reads the agreed state of the database that the settings read: the settings and the private
// namespaces. cmd/mirror reads it at the start and at a reload; Apply reads it in the transaction of a change.
func StoredState(ctx context.Context, settings func(context.Context) ([]store.Setting, error),
	namespaces func(context.Context) ([]store.Namespace, error)) (config.Stored, error) {
	rows, err := settings(ctx)
	if err != nil {
		return config.Stored{}, err
	}
	ns, err := namespaces(ctx)
	if err != nil {
		return config.Stored{}, err
	}
	st := config.Stored{Settings: make(map[string]string, len(rows)), Types: map[string]string{},
		Namespaces: map[string][]string{}}
	for _, r := range rows {
		st.Settings[r.Key] = r.Value
		if r.MirrorType != "" {
			st.Types[r.Key] = r.MirrorType
		}
	}
	for _, n := range ns {
		st.Namespaces[n.Type] = append(st.Namespaces[n.Type], n.Namespace)
	}
	return st, nil
}

// AppendAuditParts appends ev as AppendAudit does, split into several entries when its changes do not fit one.
func (a *API) AppendAuditParts(ctx context.Context, tx *store.Agreed, who APICaller, ev audit.Event) error {
	ev.Time, ev.Actor, ev.Address = a.now().UTC(), audit.Token(who.TokenID()), clientAddress(ctx)
	ev.Port = audit.AdminPort
	if who.port == UserAPIPort {
		ev.Port = audit.UserPort
	}
	return a.log.AppendParts(ctx, tx.AuditLog(), ev)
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
