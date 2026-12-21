// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service/entries"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service/cache"
	"github.com/tobias-nawa/mirror/internal/store"
)

// CallTimeout is the time limit of one API call; past it the call gets 503 unavailable
// (docs/concepts/08-api.md, "Limits").
const CallTimeout = 30 * time.Second

// APIPort is the port an API request came in on.
type APIPort string

// The ports that serve an API.
const (
	UserAPIPort  APIPort = "user"
	AdminAPIPort APIPort = "admin"
)

// Accounts checks an API token. *auth.Manager implements it; the tests use it on a store of their own.
type Accounts interface {
	Authenticate(ctx context.Context, raw string) (auth.Actor, error)
}

// APIOptions are what NewAPI needs. Store, Accounts, Audit, Settings, and NodeID are required.
type APIOptions struct {
	Store    *store.Store
	Accounts Accounts
	Audit    *audit.Log
	Settings *config.Settings
	// Ready is the answer of /readyz; nil means the node is not ready.
	Ready func() bool
	// NodeID names this node in the answers that hold node state.
	NodeID string
	// Version is the version of mirror.
	Version string
	// CACertificate is the CA certificate of mirror in PEM, which is public; empty when the node has none.
	CACertificate []byte
	// Alerts is the alert state of the node. Nil keeps none: the status and the alert list are empty.
	Alerts *alerts.Alerts
	// Decider decides a version for a request for an exemption; cmd/mirror passes the Core. Nil decides every
	// version as policy-unavailable, so nothing can be asked for.
	Decider Decider
	// Blobs are the files of this node, for the reads of storage and quarantine; nil reads none.
	Blobs *blob.Store
	// Evictor evicts a blob on request; cmd/mirror passes the one of the Core. Nil evicts nothing.
	Evictor *cache.Evictor
	// Applier puts a change of the settings of the database in force; cmd/mirror passes the reload path of the
	// node. Nil refuses every change of the settings and the private namespaces.
	Applier Applier
	// MaxEntries bounds the entries of one list on one scope; 0 means store.MaxEntriesPerScope, a value above it
	// is cut to it. Tests make it small.
	MaxEntries int
	// ApplyMirrors puts a change of the mirrors of the database in force on this node (see ApplyMirrors). Nil
	// changes only the settings of the API, which is what a test without a core needs.
	ApplyMirrors ApplyMirrors
	// CheckUpstream sends the test request of a mirror to its upstream. Nil refuses every new upstream with
	// upstream-unavailable: no mirror is stored without its test request.
	CheckUpstream CheckUpstream
	// UpstreamHealth reports the last fetch from the upstream of each mirror on this node. Nil reports none.
	UpstreamHealth UpstreamHealth
	// Now is the clock. Nil means time.Now.
	Now    func() time.Time
	Logger *slog.Logger
}

// API is the part of the core that the user API and the admin API call: the check of the caller, the limits, the
// jobs, and the read operations (docs/concepts/08-api.md). It is safe for concurrent use. The routes are in
// internal/userapi and internal/adminapi, which reach it through internal/service/user and internal/service/admin.
type API struct {
	st       *store.Store
	accounts Accounts
	log      *audit.Log
	ready    func() bool
	node     string
	version  string
	caCert   []byte
	alerts   *alerts.Alerts
	now      func() time.Time
	logger   *slog.Logger
	started  time.Time
	decider  Decider
	blobs    *blob.Store
	evictor  *cache.Evictor
	applier  Applier
	// applyMirrors and checkUpstream are the hooks of APIOptions; mirrorsMu runs one change of the mirrors at a
	// time when applyMirrors is nil.
	applyMirrors  ApplyMirrors
	checkUpstream CheckUpstream
	health        UpstreamHealth
	mirrorsMu     sync.Mutex
	// settings is the config in force; a reload replaces it.
	settings atomic.Pointer[config.Settings]

	rate       *rateLimiter
	statusRate *rateLimiter
	statusGate *gate
	// exportNode and exportToken count the exports of the audit log that run, on the node and per token.
	exportNode, exportToken *gate
	// downloads counts the downloads of files in quarantine that run on the node.
	downloads *gate
	lock      *lockout
	jobs      *jobs
	// verifyLimit is the time limit of a chain check; tests make it short.
	verifyLimit time.Duration
	// maxEntries is the most entries of one list on one scope (store.MaxEntriesPerScope); tests make it small.
	maxEntries int
	// hasUsers is set once a user exists. A user is never removed while it is the last admin, so it stays set.
	hasUsers atomic.Bool
}

// NewAPI checks the options and returns the API part of the core.
func NewAPI(opts APIOptions) (*API, error) {
	switch {
	case opts.Store == nil, opts.Accounts == nil, opts.Audit == nil, opts.Settings == nil:
		return nil, errors.New("service: the API needs the database, the accounts, the audit log, and the settings")
	case opts.NodeID == "":
		return nil, errors.New("service: the API needs the node id")
	}
	rate := opts.Settings.API.RateLimit
	if err := checkRate(rate); err != nil {
		return nil, err
	}
	a := &API{st: opts.Store, accounts: opts.Accounts, log: opts.Audit,
		ready: opts.Ready, node: opts.NodeID, version: opts.Version, caCert: opts.CACertificate, alerts: opts.Alerts,
		now: opts.Now, logger: opts.Logger, decider: opts.Decider, blobs: opts.Blobs, applier: opts.Applier,
		evictor: opts.Evictor, applyMirrors: opts.ApplyMirrors, checkUpstream: opts.CheckUpstream,
		health: opts.UpstreamHealth}
	a.settings.Store(opts.Settings)
	if a.now == nil {
		a.now = time.Now
	}
	if a.logger == nil {
		a.logger = slog.Default()
	}
	if a.ready == nil {
		a.ready = func() bool { return false }
	}
	a.started = a.now().UTC()
	a.rate = newRateLimiter(float64(rate), burstFactor*rate)
	a.statusRate = newRateLimiter(statusPerMinute/60.0, statusPerMinute)
	a.statusGate = newGate(statusAtOnce)
	a.exportNode, a.exportToken = newGate(exportsPerNode), newGate(exportsPerToken)
	a.downloads = newGate(downloadsPerNode)
	a.lock = newLockout()
	a.jobs = newJobs(a.now, a.logger)
	a.verifyLimit = verifyLimit
	a.maxEntries = store.MaxEntriesPerScope
	if opts.MaxEntries > 0 && opts.MaxEntries < a.maxEntries {
		a.maxEntries = opts.MaxEntries
	}
	return a, nil
}

// Close stops the jobs that run and waits for them until ctx ends.
func (a *API) Close(ctx context.Context) error { return a.jobs.close(ctx) }

// setupMode returns setup-mode while no user exists (docs/concepts/08-api.md, "Authentication"), and
// auth-unavailable when the database cannot tell.
func (a *API) setupMode(ctx context.Context) error {
	if a.hasUsers.Load() {
		return nil
	}
	users, err := a.st.Users(ctx)
	if err != nil {
		a.logger.Error("the API cannot read the users", "cause", "database unavailable")
		return NewProblem(ProblemAuthUnavailable, "mirror cannot read its users now, so it cannot check the "+
			"token; retry later, or tell the operator")
	}
	if len(users) == 0 {
		return NewProblem(ProblemSetupMode, "no user exists yet; finish the setup in the setup wizard or with "+
			"mirror user add")
	}
	a.hasUsers.Store(true)
	return nil
}

// change runs fn as one change of agreed state with its audit log entry. A problem of fn reaches the caller; any
// other failure is logged with a fixed text and nothing changed.
func (a *API) change(ctx context.Context, fn func(*store.Agreed) error) error {
	err := a.st.WriteAgreed(ctx, fn)
	var p *Problem
	switch {
	case err == nil, errors.As(err, &p), errors.Is(err, context.DeadlineExceeded):
		return err
	}
	a.logger.Error("an API change failed", "cause", "database write")
	return NewProblem(ProblemInternal, "mirror cannot store the change now, and nothing changed; the log of the "+
		"node has the details")
}

// PrepareReload checks the API settings of s and returns the function that puts them in force: api.rate_limit
// counts from the next request, and a bucket that holds more than the new burst is cut to it. The deny and allow
// entries of the API read the mirrors and database.ignore_settings of s from the next call.
func (a *API) PrepareReload(s *config.Settings) (commit func(), err error) {
	rate := s.API.RateLimit
	if err := checkRate(rate); err != nil {
		return nil, err
	}
	return func() {
		a.rate.setRate(float64(rate), burstFactor*rate)
		a.settings.Store(s)
	}, nil
}

// checkRate applies the range of api.rate_limit in the config reference.
func checkRate(rate int) error {
	if rate < 1 || rate > 1000 {
		return errors.New("service: api.rate_limit must be from 1 to 1000")
	}
	return nil
}

// The parts of the frame that the reads of packages, storage, and quarantine and the releases of reported versions
// need (internal/service/packages, internal/service/storage, internal/service/malware): the store of files, the
// feed ids of a version, the decisions of many versions at once, the cursor of a list that the database pages, the
// extra charge of a call that counts as several requests, and an audit log entry of a read.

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

// Evictor returns the evictions of this node, nil without one.
func (a *API) Evictor() *cache.Evictor { return a.evictor }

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
