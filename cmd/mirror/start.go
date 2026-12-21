// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/certs"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/server"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// node is a started mirror: what it opened, in the order of the start, and the servers of its ports.
type node struct {
	log      *slog.Logger
	settings *config.Settings
	paths    dataPaths
	nodeID   string
	st       *store.Store
	blobs    *blob.Store
	accounts *auth.Manager
	core     *service.Core
	feed     *feed.Feed
	updater  *feedRunner
	sweeps   *sweeper
	ca       *certs.CA
	certs    *certs.Server
	api      *service.API
	// local is the local socket of the commands; started is the time of the start.
	local   *server.Local
	started time.Time
	// repository, user, and admin are the handlers of the three ports.
	repository http.Handler
	user       http.Handler
	admin      http.Handler
	servers    []*port
}

// port is the server of one port with its name.
type port struct {
	name string
	srv  *server.Server
}

// start runs the start of docs/concepts/07-configuration.md and docs/concepts/02-user-flows.md: it checks the whole
// config file before it opens anything, then opens the key file, the storage folder, the database, the CA, and the
// core, and only then the ports. A failure closes what it opened and returns the error; a port that is turned on and
// cannot be opened stops the start.
func start(path string, stderr io.Writer, opts startOptions) (*node, error) {
	s, err := loadSettings(path, stderr)
	if err != nil {
		return nil, err
	}
	n := &node{settings: s, log: newLogger(stderr, s.Log), started: time.Now()}
	if path == "" {
		n.log.Info("no config file, using the built-in defaults")
	}
	for _, w := range s.Warnings(time.Now()) {
		n.log.Warn(w.Error())
	}
	if err := n.open(opts); err != nil {
		return nil, errors.Join(err, n.close())
	}
	return n, nil
}

// loadSettings reads and checks the config file, or returns the built-in defaults without one. Every finding is
// printed to stderr, one line each, with the line and the reason.
func loadSettings(path string, stderr io.Writer) (*config.Settings, error) {
	s := config.Defaults()
	if path != "" {
		if s = loadFile(path, stderr); s == nil {
			return nil, errReported
		}
	}
	if err := s.CheckFiles(true); err != nil {
		fmt.Fprintln(stderr, err)
		return nil, errReported
	}
	if s.Metrics.Enabled {
		// A port that is turned on and cannot be opened stops the start (docs/concepts/02-user-flows.md).
		return nil, errors.New("metrics.enabled is true, and this version has no metrics port yet. Remove the key " +
			"or set enabled = false")
	}
	return s, nil
}

// newLogger returns the log of log.level and log.format on stderr (docs/use/config-reference.md, Logging).
func newLogger(w io.Writer, l config.Log) *slog.Logger {
	var level slog.Level
	// The config allows only the four names, and UnmarshalText reads each of them.
	_ = level.UnmarshalText([]byte(l.Level))
	o := &slog.HandlerOptions{Level: level}
	if l.Format == "json" {
		return slog.New(slog.NewJSONHandler(w, o))
	}
	return slog.New(slog.NewTextHandler(w, o))
}

// open opens everything in the order of the start. What it opened stays in n, so close can undo it.
func (n *node) open(opts startOptions) error {
	paths, err := resolvePaths(n.settings)
	if err != nil {
		return err
	}
	n.paths = paths
	if err := n.openData(); err != nil {
		return err
	}
	if err := n.openCA(); err != nil {
		return err
	}
	if err := n.openCore(opts); err != nil {
		return err
	}
	if err := n.firstStart(); err != nil {
		return err
	}
	if !opts.noLocal {
		if err := n.openLocal(opts.localCalls); err != nil {
			return err
		}
	}
	if err := n.openPorts(opts.anyPort); err != nil {
		return err
	}
	n.startFeed()
	n.startSweeps()
	return nil
}

// openData opens the key file, the storage folder, the database, and the node id. The storage folder comes before
// the database: its lock keeps a second mirror on the same folders from migrating the database at the same time.
func (n *node) openData() error {
	p := n.paths
	created, err := ensureKey(p.database, p.keyFile)
	if err != nil {
		return err
	}
	if created {
		n.log.Info("created the key file of the database", "path", p.keyFile)
	}
	// blob.Open creates and checks the storage folder itself, but only below a parent that exists.
	if err := ensureFolder(filepath.Dir(p.storage)); err != nil {
		return fmt.Errorf("storage.dir: %w", err)
	}
	if n.blobs, err = blob.Open(p.storage); err != nil {
		return err
	}
	n.st, err = store.Open(p.database, p.keyFile, store.Options{Version: version,
		ManualMigration: !n.settings.Database.MigrateAtStart})
	if err != nil {
		return err
	}
	id, created, err := loadNodeID(filepath.Join(filepath.Dir(p.database), nodeIDFile))
	if err != nil {
		return err
	}
	n.nodeID = id
	if created {
		n.log.Info("created the node id", "node", id)
	}
	return nil
}

// openCore builds the audit log, the accounts, the upstream clients, and the core.
func (n *node) openCore(opts startOptions) error {
	ctx := context.Background()
	log, err := audit.New(ctx, n.st, n.nodeID)
	if err != nil {
		return err
	}
	if err := n.auditOpeners(ctx, log); err != nil {
		return err
	}
	a := n.settings.Auth
	n.accounts, err = auth.NewManager(n.st, auth.Settings{LocalAccounts: a.LocalAccounts, TokenExpiry: a.TokenExpiry,
		TokenMaxExpiry: a.TokenMaxExpiry, TokenRotationOverlap: a.TokenRotationOverlap,
		PasswordMinLength: a.PasswordMinLength, MaxSessionAge: a.MaxSessionAge, IdleTimeout: a.IdleTimeout},
		service.AuthAudit(log))
	if err != nil {
		return err
	}
	sums, err := newSums(n.st, n.log)
	if err != nil {
		return err
	}
	ads, err := newAdapters(sums)
	if err != nil {
		return err
	}
	doers := opts.upstreams
	if doers == nil {
		if doers, err = upstreamClients(n.settings, ads); err != nil {
			return err
		}
	}
	coreFeed := opts.feed
	if coreFeed == nil {
		if n.feed, err = n.openFeed(log, opts); err != nil {
			return err
		}
		coreFeed = service.FeedOf(n.feed)
	}
	n.core, err = service.New(service.Options{Settings: n.settings, Store: n.st, Blobs: n.blobs, Audit: log,
		Auth: service.NewTokens(n.accounts), Feed: coreFeed, Upstreams: doers, Logger: n.log})
	if err != nil {
		return err
	}
	n.repository = repositoryHandler(n.core, ads, n.log)
	return n.openAPI(log)
}

// auditOpeners writes a config.start entry for each setting in force that opens a strict default
// (config.Settings.Opened), with its value, reason, and owner, so the audit log shows from which start on each
// default was open, for example from when its entries name addresses in place of tokens (decision 0029,
// docs/use/config-reference.md, Settings that open a strict default). The entries commit together, and an entry
// that cannot be written stops the start: an opened default must not be in force without its record. Each one,
// a port with tls = "off" or "proxy" included, then raises the alert default-opened, which is info and logs at info
// (docs/concepts/12-alerts-and-metrics.md).
func (n *node) auditOpeners(ctx context.Context, log *audit.Log) error {
	opened := n.settings.Opened()
	if len(opened) == 0 {
		return nil
	}
	now := time.Now()
	err := n.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		for _, o := range opened {
			e := audit.Event{Time: now, Kind: audit.ConfigStart, Actor: audit.System, Mirror: o.Mirror,
				Package: o.Package, Version: o.Version, Reason: o.Reason, Notes: openedNotes(o)}
			if _, err := log.Append(ctx, w, e); err != nil {
				return fmt.Errorf("%s: %w", o.Key, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, o := range opened {
		attrs := []any{"alert", alertDefaultOpened, "setting", o.Key}
		if o.Mirror != "" {
			attrs = append(attrs, "mirror", o.Mirror)
		}
		n.log.Info("alert: a setting that opens a strict default is in force", attrs...)
	}
	return nil
}

// alertDefaultOpened is the alert of a setting in force that opens a strict default.
const alertDefaultOpened = "default-opened"

// openedNotes returns the notes of the config.start entry of o: the key first, then each fact that o has.
func openedNotes(o config.Opened) []audit.Note {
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

// shutdown cancels the feed updater, closes the ports and lets the requests in progress finish, then waits for the
// updater and lets the downloads of the core finish, all until ctx ends, and then closes the database and the
// storage folder. The ports stop together, so no port
// takes new requests while another one drains. A download runs detached from its request, so the store stays open
// until it ended.
func (n *node) shutdown(ctx context.Context) error {
	n.cancelFeed()
	errs := make([]error, len(n.servers))
	var wg sync.WaitGroup
	for i, p := range n.servers {
		wg.Go(func() {
			if err := p.srv.Shutdown(ctx); err != nil {
				errs[i] = fmt.Errorf("port %s: %w", p.name, err)
			}
		})
	}
	wg.Wait()
	n.servers = nil
	// The calls in progress on the local socket may use the core, so the socket closes before it.
	if err := n.closeLocal(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := n.waitFeed(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := n.stopSweeps(ctx); err != nil {
		errs = append(errs, err)
	}
	if n.core != nil {
		if err := n.core.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("downloads: %w", err))
		}
	}
	if n.api != nil {
		if err := n.api.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("jobs: %w", err))
		}
	}
	return errors.Join(append(errs, n.close())...)
}

// closeLocal closes the local socket, if open, and lets its calls finish until ctx ends.
func (n *node) closeLocal(ctx context.Context) error {
	if n.local == nil {
		return nil
	}
	err := n.local.Close(ctx)
	n.local = nil
	return err
}

// close closes what a start opened, in the reverse order: the ports of a start that failed, the database, and the
// storage folder.
func (n *node) close() error {
	if len(n.servers) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		return n.shutdown(ctx)
	}
	var errs []error
	if err := n.closeLocal(context.Background()); err != nil {
		errs = append(errs, err)
	}
	if err := n.stopSweeps(context.Background()); err != nil {
		errs = append(errs, err)
	}
	if n.st != nil {
		errs = append(errs, n.st.Close())
		n.st = nil
	}
	if n.blobs != nil {
		errs = append(errs, n.blobs.Close())
		n.blobs = nil
	}
	return errors.Join(errs...)
}
