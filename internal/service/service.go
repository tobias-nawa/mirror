// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package service is the core of mirror. Core answers the package requests of the repository port: it checks the
// token, parses the path with the adapter of the package type, decides every version with the policy, fetches
// metadata and files through the upstream client, verifies every file against the upstream hash and the hash
// record, stores it through the blob store, and writes an audit log entry for every serve and block
// (docs/concepts/06-architecture.md, "One package request").
//
// No byte of a package file leaves the core before its hash matched and its audit log entry was written.
package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/archive"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// Starting values of the time limits. No source sets them.
const (
	// DefaultMetadataTimeout bounds the fetch of the metadata of one request, all of its upstream documents
	// together.
	DefaultMetadataTimeout = 2 * time.Minute
	// DefaultFileTimeout bounds the download of one file: 1 GB at 1 MB per second takes about 17 minutes.
	DefaultFileTimeout = 30 * time.Minute
	// DefaultDownloadGrace is how long a download runs on after its last waiting request went away: a client that
	// retries a broken transfer finds it still running.
	DefaultDownloadGrace = 30 * time.Second
	// entryReadTimeout bounds the read of the entries of the database at the start and at a reload.
	entryReadTimeout = 30 * time.Second
)

// Starting values of the request limits. No source sets them.
const (
	// DefaultMaxDownloads bounds the downloads that run at once. Each holds an upstream connection and a temp file
	// of up to cache.max_artifact_size, so 64 downloads of 1 GB need 64 GB of free space in tmp/; a request
	// beyond it waits for a slot.
	DefaultMaxDownloads = 64
	// DefaultMaxFactReads bounds the database reads that the facts of one request take: a publish time, a hash
	// record, and a feed entry per file. The npm adapter reads up to 100000 versions of one file each; a document
	// that would need more reads is refused with size-limit.
	DefaultMaxFactReads = 400000
)

// Limits are the time, request, and archive limits of the core. A zero field takes its default.
type Limits struct {
	// MetadataTimeout bounds the fetch of the metadata of one request, and then the reading of its facts.
	MetadataTimeout time.Duration
	FileTimeout     time.Duration
	DownloadGrace   time.Duration
	MaxDownloads    int
	MaxFactReads    int
	// Archive bounds the read inside a Go module zip for its h1 hash (decision 0021).
	Archive archive.Limits
}

// Options are what New needs. Every field but Feed, Now, Logger, and Limits is required.
type Options struct {
	// Settings is the loaded config file: the mirrors, their package types, the policy, and the cache limits.
	Settings *config.Settings
	Store    *store.Store
	Blobs    *blob.Store
	Audit    *audit.Log
	// Auth checks the tokens of the repository port.
	Auth Authenticator
	// Feed answers check 3. Nil means no feed data: every version is blocked with feed-unavailable.
	Feed Feed
	// Upstreams holds the upstream client of each mirror, by mirror name: an *upstream.Client whose targets are the
	// origins the mirror may fetch from.
	//
	// TODO(#30): the server builds them from the mirror settings.
	Upstreams map[string]Doer
	// Alerts is the alert state of the node. Nil keeps no alert state: an alert is then only a log line.
	Alerts *alerts.Alerts
	// Now is the clock. Nil means time.Now.
	Now    func() time.Time
	Logger *slog.Logger
	Limits Limits
}

// Core answers the package requests of the repository port. It is safe for concurrent use.
type Core struct {
	st     *store.Store
	blobs  *blob.Store
	log    *audit.Log
	auth   Authenticator
	feed   Feed
	alerts *alerts.Alerts
	now    func() time.Time
	logger *slog.Logger
	lim    Limits
	// state holds the mirrors and feed.max_age; a reload replaces it as a whole. A request reads it once.
	state   atomic.Pointer[coreState]
	flights *flights
	// manifestReads bounds the manifests read at once for their media type (file.go).
	manifestReads chan struct{}
	changes       reportedTimes
	closed        atomic.Bool
}

// coreState is the part of the core that the config file decides.
type coreState struct {
	mirrors map[string]*mirror
	// feedMaxAge is feed.max_age, for Ready.
	feedMaxAge time.Duration
}

// New checks the options and builds the policy of every mirror. A mirror whose policy does not merge, whose
// package type has no rules, or that has no upstream client stops the start: a mirror that runs with a part of its
// policy missing would serve what the operator meant to block.
func New(opts Options) (*Core, error) {
	switch {
	case opts.Settings == nil, opts.Store == nil, opts.Blobs == nil, opts.Audit == nil:
		return nil, errors.New("service: the settings, the database, the storage folder, and the audit log are " +
			"required")
	case opts.Auth == nil:
		return nil, errors.New("service: a token check is required")
	}
	c := &Core{st: opts.Store, blobs: opts.Blobs, log: opts.Audit, auth: opts.Auth, feed: opts.Feed,
		alerts: opts.Alerts, now: opts.Now, logger: opts.Logger, lim: withDefaults(opts.Limits)}
	if c.feed == nil {
		c.feed = noFeed{}
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.logger == nil {
		c.logger = slog.Default()
	}
	st, err := c.newState(opts.Settings, opts.Upstreams)
	if err != nil {
		return nil, err
	}
	c.state.Store(st)
	c.flights = newFlights(c.lim)
	c.manifestReads = make(chan struct{}, maxManifestReads)
	return c, nil
}

func withDefaults(l Limits) Limits {
	if l.MetadataTimeout <= 0 {
		l.MetadataTimeout = DefaultMetadataTimeout
	}
	if l.FileTimeout <= 0 {
		l.FileTimeout = DefaultFileTimeout
	}
	if l.DownloadGrace <= 0 {
		l.DownloadGrace = DefaultDownloadGrace
	}
	if l.MaxDownloads <= 0 {
		l.MaxDownloads = DefaultMaxDownloads
	}
	if l.MaxFactReads <= 0 {
		l.MaxFactReads = DefaultMaxFactReads
	}
	if l.Archive == (archive.Limits{}) {
		l.Archive = archive.DefaultLimits()
	}
	return l
}

// request is one package request after the token check and the parse.
type request struct {
	c      *Core
	m      *mirror
	a      ecosystem.Adapter
	req    ecosystem.Request
	caller caller
	now    time.Time
	// pol is the policy of the mirror with the entries of the database as this request read them; nil blocks
	// with policy-unavailable.
	pol *policy.Policy
	// viaTag is the tag of a pull by tag, which the core serves as the manifest of a digest; empty otherwise.
	viaTag string
}

// Serve answers one package request. It has the signature of repoapi.Core, and cmd/mirror passes the Core to
// repoapi.New; this package does not import repoapi (docs/concepts/06-architecture.md, "Layer rules").
func (c *Core) Serve(ctx context.Context, req ecosystem.Pull) ecosystem.Answer {
	m := c.state.Load().mirrors[req.Mirror]
	who, ans, ok := c.identify(ctx, req, m)
	if !ok {
		return ans
	}
	if req.Ping {
		// identify passed: a pull token that works, since no mirror serves an empty token here.
		return ecosystem.Answer{Outcome: ecosystem.OutcomeServe, Body: io.NopCloser(strings.NewReader("")),
			Length: 0}
	}
	if m == nil || req.Adapter == nil || m.typ != req.Adapter.Type() {
		return refuse(ecosystem.Request{}, ecosystem.CodeNotFound, fmt.Sprintf("no mirror %s of this package type "+
			"exists; check the mirror name in the URL", req.Mirror))
	}
	if ans, ok := c.permit(ctx, who, m); !ok {
		return ans
	}
	parsed, err := parse(req)
	if err != nil {
		return refuseError(ecosystem.Request{}, err, ecosystem.CodeNotFound)
	}
	parsed.AnonymousPull = m.anonymous
	parsed.Private = m.credentials || m.inPrivateNamespace(parsed.Package)
	r := &request{c: c, m: m, a: req.Adapter, req: parsed, caller: who, now: c.now().UTC()}
	if r.pol, err = c.policyOf(ctx, m); err != nil {
		c.logger.Error("the deny and allow entries of the database cannot be read", "mirror", m.name,
			"error", logErr(err))
		return refuse(parsed, codePolicyUnavailable, "mirror cannot read the policy of this mirror now; retry "+
			"later, or tell the operator")
	}
	if parsed.Package != "" {
		d, done := policy.DecideName(policy.NameInput{Now: r.now, Confirmation: confirmation(), Policy: r.pol,
			Package: parsed.Package})
		if done {
			return r.blocked(ctx, subject{pkg: parsed.Package}, d)
		}
	}
	switch parsed.Kind {
	case ecosystem.KindMetadata:
		return r.metadata(ctx)
	case ecosystem.KindFile:
		return r.file(ctx)
	}
	return refuse(parsed, ecosystem.CodeNotFound, "the path names no metadata and no file")
}

// parse asks the adapter for the request of req. The query of the URL reaches only a Pager, which checks it; every
// other adapter never sees it.
func parse(req ecosystem.Pull) (ecosystem.Request, error) {
	parsed, err := req.Adapter.Parse(req.Method, req.Path, req.Accept)
	if p, ok := req.Adapter.(ecosystem.Pager); ok && err == nil {
		parsed.Query, err = p.PageQuery(parsed, req.RawQuery)
	}
	return parsed, err
}

// confirmation is the confirmation of a single node, which confirms itself (decision 0037).
//
// TODO(#110): the confirmation of the leader of a cluster.
func confirmation() policy.Confirmation {
	return policy.Confirmation{Held: true, MaxAge: policy.DefaultConfirmationMaxAge}
}

// newCoreState builds every mirror of s with its upstream client from doers.
func newCoreState(s *config.Settings, doers map[string]Doer) (*coreState, error) {
	mirrors, err := buildMirrors(s, doers)
	if err != nil {
		return nil, err
	}
	return &coreState{mirrors: mirrors, feedMaxAge: s.Feed.MaxAge}, nil
}

// PrepareReload builds the mirrors of s with the upstream clients doers, with the checks of New, and returns the
// function that puts them in force. It changes nothing: a mirror that does not build refuses the whole reload. A
// request that is being answered finishes with the mirror it started with (docs/concepts/07-configuration.md,
// Reload).
func (c *Core) PrepareReload(s *config.Settings, doers map[string]Doer) (commit func(), err error) {
	st, err := c.newState(s, doers)
	if err != nil {
		return nil, err
	}
	return func() { c.state.Store(st) }, nil
}

// newState builds the mirrors of s and refuses settings in which a mirror has another package type than the entries
// of the database that were added on it, with their ids (see CheckEntryTypes), at the start and at a reload.
func (c *Core) newState(s *config.Settings, doers map[string]Doer) (*coreState, error) {
	st, err := newCoreState(s, doers)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), entryReadTimeout)
	defer cancel()
	if err := CheckEntryTypes(ctx, c.st, s); err != nil {
		return nil, err
	}
	return st, nil
}
