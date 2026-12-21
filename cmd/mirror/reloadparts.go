// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/certs"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/feed"
	"github.com/tobias-nawa/mirror/internal/server"
	"github.com/tobias-nawa/mirror/internal/service"
)

// reload is a reload whose parts are built and checked, and of which nothing is in force yet. open opens the new
// listeners, commit puts everything in force together, and abort closes what open opened.
type reload struct {
	n       *node
	next    *config.Settings
	auth    auth.Settings
	doers   map[string]service.Doer
	issuer  *certs.Server
	logs    slog.Handler
	commits []func()
	// userUI and adminUI are the web UIs of next; nil where web_ui is off.
	userUI, adminUI http.Handler
	// contents are the contents of the files that next names; opened are the settings that next opens anew.
	contents map[string]config.Content
	opened   []config.Opened
	ports    []reloadPort
	// pending holds the ports that open prepared, in the order of ports; closing those that the settings turn off.
	pending []pendingPort
	closing []*port
}

// reloadPort is a port that the new settings turn on, with the config of its server.
type reloadPort struct {
	spec portSpec
	cfg  server.Config
}

// pendingPort is a port whose new listeners are open, and whose server is new when the port was off.
type pendingPort struct {
	p       *port
	pending *server.Pending
	fresh   bool
	// cfg is the config the port takes with the reload.
	cfg server.Config
}

// prepareReload builds every part of next that can fail and changes nothing: the accounts, the API, the upstream
// clients and the mirrors of the core, the feed, the server certificate, and the config of each port, which reads
// the TLS files of the operator again.
func (n *node) prepareReload(ctx context.Context, next *config.Settings) (*reload, error) {
	cur := n.settings()
	r := &reload{n: n, next: next, auth: authSettings(next.Auth), issuer: n.certs,
		logs: newLogger(n.stderr, next.Log).Handler()}
	if err := r.auth.Check(); err != nil {
		return nil, err
	}
	if err := r.prepareCore(ctx, cur); err != nil {
		return nil, err
	}
	var err error
	if r.userUI, r.adminUI, err = n.webUIs(next); err != nil {
		return nil, err
	}
	if !slices.Equal(cur.TLS.Names, next.TLS.Names) {
		if r.issuer, err = n.ca.NewServer(next.TLS.Names); err != nil {
			return nil, fmt.Errorf("tls.names: %w", err)
		}
	}
	for _, spec := range n.portSpecs(next) {
		if !spec.on {
			continue
		}
		cfg, err := portConfig(spec.name, spec.l, spec.health, r.issuer)
		if err != nil {
			return nil, err
		}
		r.ports = append(r.ports, reloadPort{spec: spec, cfg: cfg})
	}
	return r, nil
}

// prepareCore prepares the parts of r.next that read the mirrors: the API, the upstream clients and the mirrors of
// the core, and the feed. A change of a mirror through the admin API prepares only these.
func (r *reload) prepareCore(ctx context.Context, cur *config.Settings) error {
	n, next := r.n, r.next
	commitAPI, err := n.api.PrepareReload(next)
	if err != nil {
		return err
	}
	if r.doers, err = n.upstreams(next); err != nil {
		return err
	}
	commitCore, err := n.core.PrepareReload(next, r.doers)
	if err != nil {
		return err
	}
	r.commits = append(r.commits, commitAPI, commitCore)
	if n.feed != nil {
		commitFeed, err := n.prepareFeed(ctx, cur, next)
		if err != nil {
			return err
		}
		r.commits = append(r.commits, commitFeed)
	}
	return nil
}

// prepareFeed prepares the feed settings of next: the package types of its mirrors and the feed limits. A new
// feed.max_archive_size needs a new client, whose size limit covers the archive.
func (n *node) prepareFeed(ctx context.Context, cur, next *config.Settings) (func(), error) {
	f := next.Feed
	s := feed.Settings{MaxAge: f.MaxAge, MaxArchiveSize: int64(f.MaxArchiveSize), MaxChanged: f.MaxChangedRecords}
	for _, name := range sortedNames(next.Mirrors) {
		s.Types = append(s.Types, next.Mirrors[name].Type)
	}
	if n.opts.feedClient == nil && f.MaxArchiveSize != cur.Feed.MaxArchiveSize {
		c, err := feed.NewClient(int64(f.MaxArchiveSize))
		if err != nil {
			return nil, err
		}
		s.Client = c
	}
	return n.feed.PrepareReload(ctx, s)
}

// server returns the server of the port name in force, or nil.
func (n *node) server(name string) *port {
	for _, p := range n.servers {
		if p.name == name {
			return p
		}
	}
	return nil
}

// open opens the new listeners of every port: a port that stays on keeps a listener on the same address and port,
// and a port that the settings turn on gets a new server. A listener that cannot be opened closes what open opened
// and changes nothing.
func (r *reload) open() error {
	n := r.n
	on := map[string]bool{}
	for _, rp := range r.ports {
		on[rp.spec.name] = true
		cfg := rp.cfg
		p := n.server(rp.spec.name)
		if n.opts.anyPort {
			// Tests let the system pick the port; a port that stays on keeps the one it got.
			cfg.Port = 0
			if p != nil && len(p.srv.Addrs()) > 0 {
				cfg.Port = p.srv.Addrs()[0].Port()
			}
		}
		pp, err := r.prepare(p, rp.spec, cfg)
		if err != nil {
			r.abort()
			return err
		}
		r.pending = append(r.pending, pp)
	}
	for _, p := range n.servers {
		if !on[p.name] {
			r.closing = append(r.closing, p)
		}
	}
	return nil
}

// prepare opens the new listeners of one port: on the server p, or on a new server when p is nil.
func (r *reload) prepare(p *port, spec portSpec, cfg server.Config) (pendingPort, error) {
	if p != nil {
		pending, err := p.srv.Prepare(cfg)
		return pendingPort{p: p, pending: pending, cfg: cfg}, err
	}
	srv, err := server.New(cfg, spec.handler, r.n.core.Ready, r.n.log)
	if err != nil {
		return pendingPort{}, err
	}
	pending, err := srv.PrepareStart()
	return pendingPort{p: &port{name: spec.name, srv: srv}, pending: pending, fresh: true, cfg: cfg}, err
}

// abort closes the listeners that open opened.
func (r *reload) abort() {
	for _, pp := range r.pending {
		pp.pending.Abort()
	}
	r.pending = nil
}

// commit puts the new settings in force, each part in one step and all of them back to back: nothing in it can
// fail but the end of the sessions of local accounts, which the next sweep repeats. Then the ports that the settings
// turned off close, and their requests in progress finish.
func (r *reload) commit(ctx context.Context) {
	n := r.n
	n.logs.set(r.logs)
	n.live.Store(r.next)
	n.contents = r.contents
	for _, c := range r.commits {
		c()
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), authTimeout)
	defer cancel()
	if err := n.accounts.Reload(actx, r.auth); err != nil {
		n.log.Error("the sessions of local accounts did not end; the next sweep ends them", "error", err)
	}
	n.certs = r.issuer
	n.user.set(portHandler(r.next.User.API, n.userAPI, r.userUI))
	n.admin.set(portHandler(r.next.Admin.API, n.adminAPI, r.adminUI))
	servers := make([]*port, 0, len(r.pending))
	// The certificate sources follow the servers in force: a port that did not take the reload keeps its source.
	old, sources := n.tlsPorts.Load(), certSources{}
	for _, pp := range r.pending {
		if err := pp.pending.Commit(); err != nil {
			n.log.Error("a port did not take the reload", "port", pp.p.name, "error", err)
			if pp.fresh {
				continue
			}
			if old != nil && (*old)[pp.p.name] != nil {
				sources[pp.p.name] = (*old)[pp.p.name]
			}
		} else {
			sources.add(pp.p.name, pp.cfg, r.issuer)
		}
		servers = append(servers, pp.p)
		n.log.Info("port listens", "port", pp.p.name, "addresses", fmt.Sprint(pp.p.srv.Addrs()))
	}
	n.servers = servers
	n.tlsPorts.Store(&sources)
	if r.next.Metrics.Enabled {
		n.kickGauges()
	}
	for _, p := range r.closing {
		n.closePort(p)
	}
	n.closeIdle(r.doers)
	n.logReload(r.next, r.opened)
}

// closePort shuts the server of a port down that a reload turned off, and lets its requests finish in the
// background, at most until the time of a stop. The caller holds n.reloadMu.
func (n *node) closePort(p *port) {
	n.log.Info("port is off: "+offReason(p.name), "port", p.name)
	done := make(chan struct{})
	n.draining = append(n.draining, done)
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := p.srv.Shutdown(ctx); err != nil {
			n.log.Warn("a port that a reload closed did not finish its requests in time", "port", p.name)
		}
	}()
}

// waitDraining waits until the ports that a reload closed finished, until ctx ends. Call it after the stop took the
// servers: no reload adds a port then.
func (n *node) waitDraining(ctx context.Context) error {
	for _, done := range n.draining {
		// A port that finished is never reported as late, also when ctx ended as well: select picks at random.
		select {
		case <-done:
			continue
		default:
		}
		select {
		case <-done:
		case <-ctx.Done():
			return fmt.Errorf("the ports that a reload closed did not stop in time: %w", ctx.Err())
		}
	}
	return nil
}

// closeIdle puts the upstream clients next in force and closes the idle connections of the clients they replace;
// a request that uses one finishes.
func (n *node) closeIdle(next map[string]service.Doer) {
	for name, d := range n.doers {
		if c, ok := d.(interface{ CloseIdleConnections() }); ok && next[name] != d {
			c.CloseIdleConnections()
		}
	}
	n.doers = next
}

// logReload logs the reload, the warnings of the file, and the alert default-opened for each setting that the
// reload opens, with the attributes of the start. It clears the alert of each setting that next no longer opens.
func (n *node) logReload(next *config.Settings, opened []config.Opened) {
	n.log.Info("config reloaded", "file", n.path)
	for _, w := range warningTexts(next) {
		n.log.Warn("config file warning", "finding", w)
	}
	for _, o := range opened {
		n.alertOpened(o)
	}
	n.clearClosed(context.Background(), next)
}
