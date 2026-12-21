// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service/entries"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The parts of the frame that the reads of packages, storage, and quarantine and the releases of reported versions
// need (internal/service/packages, internal/service/storage, internal/service/malware): the store of files, the
// feed ids of a version, the decisions of many versions at once, the cursor of a list that the database pages, the
// extra charge of a call that counts as several requests, an audit log entry of a read, and the export of the
// audit log.

// Reporter names the feed records that report a version. *Core is one; a Decider that is no Reporter names none.
type Reporter interface {
	// FeedReports returns what the feed says about the version of pkg on the mirror, with the ids of the records
	// that report it or cannot rule it out.
	FeedReports(ctx context.Context, mirror, pkg, version string) (policy.Feed, []string, error)
}

// ManyDecider decides many versions of one package at once. *Core is one; for another Decider, DecideAll asks
// for each version.
type ManyDecider interface {
	// StoredDecisions decides each version as StoredDecision does; a version the node never read gets the code
	// version-not-seen, which no policy code has, in place of an error.
	StoredDecisions(ctx context.Context, mirror, pkg, raw string, versions []string) ([]policy.Decision, error)
}

// PrivateNamer tells a name in a private namespace of the package type of a mirror. *Core is one; for another
// Decider no name is private.
type PrivateNamer interface {
	InPrivateNamespace(mirror, pkg string) bool
}

// InPrivateNamespace reports whether pkg, in its normal form, is in a private namespace of the package type of the
// mirror.
func (a *API) InPrivateNamespace(mirror, pkg string) bool {
	p, ok := a.decider.(PrivateNamer)
	return ok && p.InPrivateNamespace(mirror, pkg)
}

// InPrivateNamespace reports whether pkg is in a private namespace of the package type of the mirror; false for a
// mirror that the config does not hold.
func (c *Core) InPrivateNamespace(mirror, pkg string) bool {
	m := c.state.Load().mirrors[mirror]
	return m != nil && m.inPrivateNamespace(pkg)
}

// CodeNotSeen marks a version in the answer of StoredDecisions that the node holds no record of.
const CodeNotSeen policy.Code = "version-not-seen"

// Blobs returns the files of this node; nil when the API has none.
func (a *API) Blobs() *blob.Store { return a.blobs }

// NodeID names this node in the answers that hold node state.
func (a *API) NodeID() string { return a.node }

// FeedReports returns what the feed says about a version and the ids of the records that report it. Without a
// Reporter the feed is unknown, which blocks a release as the policy does.
func (a *API) FeedReports(ctx context.Context, mirror, pkg, version string) (policy.Feed, []string, error) {
	r, ok := a.decider.(Reporter)
	if !ok {
		return policy.Feed{}, nil, nil
	}
	return r.FeedReports(ctx, mirror, pkg, version)
}

// DecideAll decides the versions of one package (see ManyDecider).
func (a *API) DecideAll(ctx context.Context, mirror, pkg, raw string, versions []string) ([]policy.Decision, error) {
	if m, ok := a.decider.(ManyDecider); ok {
		return m.StoredDecisions(ctx, mirror, pkg, raw, versions)
	}
	out := make([]policy.Decision, len(versions))
	for i, v := range versions {
		d, err := a.Decide(ctx, mirror, pkg, raw, v)
		switch {
		case errors.Is(err, ErrNotSeen):
			d = policy.Decision{Action: policy.ActionBlock, Code: CodeNotSeen}
		case err != nil:
			return nil, err
		}
		out[i] = d
	}
	return out, nil
}

// Charge counts n more requests of the token of who, for a call that counts as more than one once its body is read
// (checkVersions; docs/concepts/08-api.md, "Limits").
func (a *API) Charge(who APICaller, n int) error {
	if n <= 0 {
		return nil
	}
	if wait := a.rate.take(who.TokenID(), n, a.now()); wait > 0 {
		return &Problem{Code: ProblemRateLimited, RetryAfter: wait,
			Detail: "this call counts as more requests than api.rate_limit allows now; wait, or send fewer versions"}
	}
	return nil
}

// Position returns the sort key and the id of the cursor of p; ok is false on the first page.
func (p PageRequest) Position() (key, id string, ok bool) {
	return p.After.key, p.After.id, p.After.set
}

// Cursor returns the next_cursor of a page that ends at the item with sort key and id, for a list that the
// database pages itself.
func (p PageRequest) Cursor(key, id string) string { return encodeCursor(p.binding, key, id) }

// AppendReadAudit writes the entry of a read that writes one, such as quarantine.download, as who at the time of
// the call. A failure is audit-unavailable: the read must not happen without its entry.
func (a *API) AppendReadAudit(ctx context.Context, who APICaller, ev audit.Event) error {
	ev.Time, ev.Actor, ev.Address = a.now().UTC(), audit.Token(who.TokenID()), clientAddress(ctx)
	ev.Port = audit.AdminPort
	if who.port == UserAPIPort {
		ev.Port = audit.UserPort
	}
	err := a.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		_, err := a.log.Append(ctx, w, ev)
		return err
	})
	if err != nil {
		return a.AuditUnavailable()
	}
	return nil
}

// AuditUnavailable logs a failed audit log entry with a fixed text and returns the problem for the caller.
func (a *API) AuditUnavailable() error {
	a.logger.Error("an API call cannot write its audit log entry", "cause", "database write")
	return NewProblem(ProblemAuditUnavailable, "mirror cannot write the audit log entry of this call now, so "+
		"nothing happened; retry later, or tell the operator")
}

// ExportParams are the query parameters of exportAuditEntries.
var ExportParams = []string{"since", "until", "kind", "code", "mirror", "package", "version", "actor", "address"}

// The exports of the audit log at once (docs/concepts/08-api.md, "Jobs").
const (
	exportsPerNode  = 2
	exportsPerToken = 1
)

// downloadsPerNode is the most downloads of files in quarantine that run at once on a node
// (docs/concepts/08-api.md, "Limits"): each holds a file open for up to the time limit of an export.
const downloadsPerNode = 2

// EnterDownload counts one more download of a file in quarantine on the node; the caller must call leave once when
// the download ends. A node that runs downloadsPerNode already answers rate-limited.
func (a *API) EnterDownload() (leave func(), err error) {
	if !a.downloads.enter("") {
		return nil, &Problem{Code: ProblemRateLimited, RetryAfter: 60,
			Detail: "this node sends 2 files from quarantine already; wait for one to end"}
	}
	var once sync.Once
	return func() { once.Do(func() { a.downloads.leave("") }) }, nil
}

// ExportTimeout is the time limit of the call exportAuditEntries: the write timeout of internal/server
// (docs/concepts/08-api.md, "Limits").
const ExportTimeout = 30 * time.Minute

// AuditExport is an export of the audit log that passed its checks: Name is the file name of the answer, and Write
// writes the lines. Write must be called once; the next export may start when it returns.
type AuditExport struct {
	Name  string
	Write func(w io.Writer) error
}

// ExportAudit checks an export of the audit log of this node (exportAuditEntries): the scope, the filters, and the
// exports that run. Write writes the lines; more than audit.ExportLimit entries fail there, before the first line,
// with invalid-request.
func (a *API) ExportAudit(ctx context.Context, who APICaller, q Query) (AuditExport, error) {
	if err := a.Require(who, "audit.read"); err != nil {
		return AuditExport{}, err
	}
	f, _, err := auditFilter(q)
	if err != nil {
		return AuditExport{}, err
	}
	key := who.TokenID()
	if !a.exportNode.enter("") {
		return AuditExport{}, &Problem{Code: ProblemRateLimited, RetryAfter: 60,
			Detail: "this node runs 2 exports of the audit log already; wait for one to end"}
	}
	if !a.exportToken.enter(key) {
		a.exportNode.leave("")
		return AuditExport{}, &Problem{Code: ProblemRateLimited, RetryAfter: 60,
			Detail: "this token runs an export of the audit log already; wait for it to end"}
	}
	name := "mirror-audit-" + a.node + "-" + a.now().UTC().Format("20060102T150405Z") + ".jsonl"
	return AuditExport{Name: name, Write: func(w io.Writer) error {
		defer a.exportNode.leave("")
		defer a.exportToken.leave(key)
		_, err := a.log.Export(ctx, f, w)
		switch {
		case errors.Is(err, audit.ErrExportTooLarge):
			return NewProblem(ProblemInvalidRequest, "more than 1000000 entries match; export a shorter time "+
				"with since and until")
		case err != nil && ctx.Err() == nil:
			a.logger.Error("an export of the audit log failed", "cause", "database read")
		}
		return err
	}}, nil
}

// FeedReports returns what the feed says about the version of pkg on the mirror, with the ids of its reports. A
// feed that cannot name ids answers the status alone.
func (c *Core) FeedReports(ctx context.Context, mirror, pkg, version string) (policy.Feed, []string, error) {
	m := c.state.Load().mirrors[mirror]
	if m == nil {
		return policy.Feed{}, nil, ErrNoMirror
	}
	if r, ok := c.feed.(feedReporter); ok {
		return r.reports(ctx, m.typ, pkg, version)
	}
	f, err := c.feed.Lookup(ctx, m.typ, pkg, version)
	return f, nil, err
}

// feedReporter is a Feed that names the records of a version; feedLink is one.
type feedReporter interface {
	reports(ctx context.Context, typ, pkg, version string) (policy.Feed, []string, error)
}

func (l feedLink) reports(ctx context.Context, typ, pkg, version string) (policy.Feed, []string, error) {
	a, err := l.f.Lookup(ctx, typ, pkg, version)
	if err != nil {
		return policy.Feed{}, nil, err
	}
	return feedStatus(a), a.Reports, nil
}

// StoredDecisions decides each version of pkg on the mirror as StoredDecision does, with the policy and the
// records of the package read once.
func (c *Core) StoredDecisions(ctx context.Context, mirror, pkg, raw string, versions []string) (
	[]policy.Decision, error) {
	m := c.state.Load().mirrors[mirror]
	if m == nil {
		return nil, ErrNoMirror
	}
	pol, err := c.policyOf(ctx, m)
	if err != nil {
		return nil, err
	}
	seen, err := c.seenOfPackage(ctx, m.typ, pkg, raw)
	if err != nil {
		return nil, err
	}
	now := c.now().UTC()
	out := make([]policy.Decision, len(versions))
	for i, v := range versions {
		published, ok := seen.at(v)
		if !ok {
			out[i] = policy.Decision{Action: policy.ActionBlock, Code: CodeNotSeen}
			continue
		}
		feed, err := c.feed.Lookup(ctx, m.typ, pkg, v)
		if err != nil {
			feed = policy.Feed{}
		}
		out[i] = policy.Decide(policy.Input{Now: now, Confirmation: confirmation(), Policy: pol, Feed: feed,
			Version: policy.Version{Package: pkg, Version: v, Published: published,
				PublishedKnown: !published.IsZero(), Hash: policy.HashFirstSeen}})
	}
	return out, nil
}

// packageSeen is what the store holds of the versions of one package, for seenAt without a read per version.
type packageSeen struct {
	rows     []store.SeenVersion
	sighted  map[string]bool
	exactKey policy.VersionKey
}

func (c *Core) seenOfPackage(ctx context.Context, typ, pkg, raw string) (packageSeen, error) {
	r, ok := entries.RulesOf(typ)
	if !ok {
		return packageSeen{}, nil
	}
	names := []string{pkg}
	if raw != pkg {
		names = append(names, raw)
	}
	rows, err := c.st.SeenVersions(ctx, typ, names...)
	if err != nil {
		return packageSeen{}, err
	}
	p := packageSeen{rows: rows, sighted: map[string]bool{}, exactKey: r.ExactKey}
	for _, n := range names {
		sights, err := c.st.VersionSights(ctx, typ, n)
		if err != nil {
			return packageSeen{}, err
		}
		for _, v := range sights {
			p.sighted[v.Version] = true
		}
	}
	return p, nil
}

// at returns the publish time of version and whether the store holds a record of it, as seenAt does.
func (p packageSeen) at(version string) (time.Time, bool) {
	if p.exactKey == nil {
		return time.Time{}, false
	}
	want, err := p.exactKey(version)
	if err != nil {
		return time.Time{}, false
	}
	published, seen := publishedIn(p.rows, p.exactKey, want)
	return published, seen || p.sighted[want]
}

// DecisionMessage is the message of decision d of the version of pkg of package type typ, published at published, as
// a client gets it on a block (see request.message) and as the API shows it with a decision. A serve says so with its
// code; a version the node never read says what to do.
func DecisionMessage(typ, pkg, version string, published time.Time, d policy.Decision, now time.Time) string {
	what := typ + " package " + pkg + " " + version + " (" + string(d.Code) + ")"
	switch {
	case d.Code == CodeNotSeen:
		return "mirror holds no record of " + what + "; a client that asks for it starts a fetch."
	case d.Action == policy.ActionServe:
		return "served " + what + "."
	}
	return "blocked " + what + ": " + reason(subject{pkg: pkg, version: version, published: published}, d, now)
}
