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
	"sync/atomic"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/certs"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/i18n"
	"github.com/tobias-nawa/mirror/internal/server"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// node is a started mirror: what it opened, in the order of the start, and the servers of its ports.
type node struct {
	log *slog.Logger
	// logs is the handler of log; a reload changes its level and format.
	logs logSwitch
	// live holds the settings in force: read them with settings, once per request. A reload replaces them.
	live *config.Live
	// path is the config file, absolute, or empty for the built-in defaults; stderr and opts are those of the
	// start, which a reload uses again.
	path   string
	stderr io.Writer
	opts   startOptions
	// health records the fetches from each upstream, for the upstream state of the API.
	health   *upstreamHealth
	paths    dataPaths
	nodeID   string
	st       *store.Store
	blobs    *blob.Store
	accounts *auth.Manager
	core     *service.Core
	audit    *audit.Log
	alerts   *alerts.Alerts
	adapters []ecosystem.Adapter
	// doers are the upstream clients of the mirrors in force.
	doers   map[string]service.Doer
	feed    *feed.Feed
	updater *feedRunner
	sweeps  *sweeper
	ca      *certs.CA
	certs   *certs.Server
	api     *service.API
	// local is the local socket of the commands; started is the time of the start.
	local   *server.Local
	started time.Time
	// repository, user, and admin are the handlers of the three ports; userAPI and adminAPI are the APIs that the
	// handlers of the user port and the admin port route to when api is on.
	repository http.Handler
	metrics    http.Handler
	user       *swapHandler
	admin      *swapHandler
	userAPI    http.Handler
	adminAPI   http.Handler
	// text is the translated text of the web UIs.
	text *i18n.Catalog
	// reloadMu lets one reload at a time change the node, and keeps a stop from taking the servers while a reload
	// changes them. running is set when the start is complete and cleared when the stop takes the servers: a reload
	// changes the node only while it is set.
	reloadMu reloadLock
	servers  []*port
	// tlsPorts holds the certificate sources of the ports in force, for the metrics, which read it while a reload
	// replaces it.
	tlsPorts atomic.Pointer[certSources]
	// gauges are the numbers of the metrics from the last read of the database; gaugeMu lets one read at a time
	// store them, and gaugeKick asks the sweep for a read now.
	gauges    atomic.Pointer[gauges]
	gaugeMu   sync.Mutex
	gaugeKick chan struct{}
	// contents are the contents of the files that the settings in force name, to show a renewed certificate.
	contents map[string]config.Content
	running  bool
	// draining holds a channel for each port that a reload closed, closed when its server finished its requests.
	draining []chan struct{}
}

// settings returns the settings in force. A caller reads them once per request and never changes them.
func (n *node) settings() *config.Settings { return n.live.Load() }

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
	logs := newLogSwitch(newLogger(stderr, s.Log).Handler())
	n := &node{live: config.NewLive(s), log: slog.New(logs), logs: logs, stderr: stderr, started: time.Now(),
		health: newUpstreamHealth(time.Now), gaugeKick: make(chan struct{}, 1)}
	if path == "" {
		n.log.Info("no config file, using the built-in defaults")
	} else if n.path, err = filepath.Abs(path); err != nil {
		return nil, fmt.Errorf("the path of the config file: %w", err)
	}
	// The mirrors of the database are not read yet; openCore logs their warnings once it has.
	for _, w := range s.FileWarnings(time.Now()) {
		n.log.Warn("config file warning", "finding", w.Error())
	}
	n.contents = s.Contents()
	if err := n.open(opts); err != nil {
		return nil, errors.Join(err, n.close())
	}
	n.reloadMu.Lock()
	n.running = true
	n.reloadMu.Unlock()
	return n, nil
}

// loadSettings reads and checks the config file, or returns the built-in defaults without one. Every finding is
// printed to stderr, one line each, with the line and the reason.
func loadSettings(path string, stderr io.Writer) (*config.Settings, error) {
	s, err := checkedSettings(path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return nil, errReported
	}
	return s, nil
}

// checkedSettings reads and checks the config file as the start does, or returns the built-in defaults without one.
// The error holds every finding, one per line, with the line and the reason.
func checkedSettings(path string) (*config.Settings, error) {
	s := config.Defaults()
	if path != "" {
		data, err := readFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s: cannot read the config file: %v", path, err)
		}
		if s, err = config.Load(path, data); err != nil {
			return nil, err
		}
	}
	if err := s.CheckFiles(true); err != nil {
		return nil, err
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
	paths, err := resolvePaths(n.settings())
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
	if n.settings().Metrics.Enabled {
		// The first scrape gets numbers; a failed read leaves the scrapes at 503 until the sweep reads them.
		if err := n.refreshGauges(context.Background(), time.Now()); err != nil {
			n.log.Error("the numbers of the metrics were not read", "error", err)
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
		ManualMigration: !n.settings().Database.MigrateAtStart})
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

// openCore builds the audit log, the accounts, the upstream clients, and the core. It keeps opts for the reloads.
func (n *node) openCore(opts startOptions) error {
	n.opts = opts
	ctx := context.Background()
	log, err := audit.New(ctx, n.st, n.nodeID)
	if err != nil {
		return err
	}
	if err := n.openAlerts(log); err != nil {
		return err
	}
	s, taken, err := n.withDatabaseMirrors(ctx, n.settings())
	if err != nil {
		return err
	}
	n.live.Store(s)
	for _, w := range s.DatabaseWarnings() {
		n.log.Warn("database setting warning", "finding", w.Error())
	}
	n.dropTaken(ctx, log, taken)
	if err := n.auditOpeners(ctx, log); err != nil {
		return err
	}
	n.clearClosed(ctx, n.settings())
	n.audit = log
	n.accounts, err = auth.NewManager(n.st, authSettings(n.settings().Auth), service.AuthAuditWithAlerts(log,
		n.alerts))
	if err != nil {
		return err
	}
	sums, err := newSums(n.st, n.log, n.sumsAlert)
	if err != nil {
		return err
	}
	if n.adapters, err = newAdapters(sums); err != nil {
		return err
	}
	doers, err := n.upstreams(n.settings())
	if err != nil {
		return err
	}
	n.doers = doers
	coreFeed := opts.feed
	if coreFeed == nil {
		if n.feed, err = n.openFeed(log, opts); err != nil {
			return err
		}
		coreFeed = service.FeedOf(n.feed)
	}
	n.core, err = service.New(service.Options{Settings: n.settings(), Store: n.st, Blobs: n.blobs, Audit: log,
		Auth: service.NewTokens(n.accounts), Feed: coreFeed, Upstreams: doers, Logger: n.log, Alerts: n.alerts})
	if err != nil {
		return err
	}
	n.repository = repositoryHandler(n.core, n.adapters, n.log)
	if err := n.openAPI(log); err != nil {
		return err
	}
	n.metrics = n.metricsHandler()
	return nil
}

// auditOpeners writes a config.start entry for each setting in force that opens a strict default
// (config.Settings.Opened), with its value, reason, and owner, so the audit log shows from which start on each
// default was open, for example from when its entries name addresses in place of tokens (decision 0029,
// docs/use/config-reference.md, Settings that open a strict default). The entries commit together, and an entry
// that cannot be written stops the start: an opened default must not be in force without its record. Each one,
// a port with tls = "off" or "proxy" included, raises the alert default-opened in the same transaction, which is
// info and logs at info (docs/concepts/12-alerts-and-metrics.md).
func (n *node) auditOpeners(ctx context.Context, log *audit.Log) error {
	opened := n.settings().Opened()
	if len(opened) == 0 {
		return nil
	}
	now := time.Now()
	err := n.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		for _, o := range opened {
			e := audit.Event{Time: now, Kind: audit.ConfigStart, Actor: audit.System, Mirror: o.Mirror,
				Package: o.Package, Version: o.Version, Reason: o.Reason, Notes: openedNotes(o)}
			entry, err := log.Append(ctx, w, e)
			if err == nil {
				err = n.raiseOpened(ctx, w, o, entry)
			}
			if err != nil {
				return fmt.Errorf("%s: %w", o.Key, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, o := range opened {
		n.alertOpened(o)
	}
	return nil
}

// alertOpened logs the alert default-opened for o, at the start and at a reload that opens it, with its key.
func (n *node) alertOpened(o config.Opened) {
	attrs := []any{"alert", alertDefaultOpened, "setting", o.Key}
	if o.Mirror != "" {
		attrs = append(attrs, "mirror", o.Mirror)
	}
	n.log.Info("alert: a setting that opens a strict default is in force", attrs...)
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
	// A reload holds the lock for a bounded time; a stop still waits for it only until its own end.
	if err := n.reloadMu.LockContext(ctx); err != nil {
		return fmt.Errorf("a reload did not end before the stop: %w", err)
	}
	servers := n.servers
	n.servers, n.running = nil, false
	n.reloadMu.Unlock()
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, p := range servers {
		wg.Go(func() {
			if err := p.srv.Shutdown(ctx); err != nil {
				errs[i] = fmt.Errorf("port %s: %w", p.name, err)
			}
		})
	}
	wg.Wait()
	if err := n.waitDraining(ctx); err != nil {
		errs = append(errs, err)
	}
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

// close closes what a start opened, in the reverse order: the ports of a start that failed, the lock on the CA
// folder, the database, and the storage folder.
func (n *node) close() error {
	n.reloadMu.Lock()
	serving := len(n.servers) > 0
	n.reloadMu.Unlock()
	if serving {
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
	if n.ca != nil {
		errs = append(errs, n.ca.Close())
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
