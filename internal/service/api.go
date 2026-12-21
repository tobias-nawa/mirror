// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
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
	lock       *lockout
	jobs       *jobs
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
		now: opts.Now, logger: opts.Logger, decider: opts.Decider, applier: opts.Applier, applyMirrors: opts.ApplyMirrors,
		checkUpstream: opts.CheckUpstream, health: opts.UpstreamHealth}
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
