// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package server runs the HTTP server of one port: its listeners, TLS mode, limits and timeouts, the client address
// from a trusted proxy, and the bare health endpoints /livez and /readyz. It knows no other route; the caller passes
// the handler of the port.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
)

// ErrClosed is returned by every method after Shutdown.
var ErrClosed = errors.New("server is shut down")

// Server is the HTTP server of one port. Its methods are safe for concurrent use.
type Server struct {
	handler http.Handler
	readyFn func() bool
	log     *slog.Logger
	listen  listenFunc
	// serving is true while the listeners are open. Requests on connections that are still open after it turned
	// false get 503.
	serving atomic.Bool

	mu      sync.Mutex
	cfg     Config
	started bool
	closed  bool
	want    bool // the last SetServing
	live    *generation
	sockets []*socket
	drains  map[*generation]struct{}

	refusals refusalLog

	acceptors sync.WaitGroup
}

// New checks the config and returns a server that is not started. handler serves every request except the health
// endpoints. ready reports whether this node may serve; nil means always. log nil means slog.Default().
func New(cfg Config, handler http.Handler, ready func() bool, log *slog.Logger) (*Server, error) {
	if handler == nil {
		return nil, fmt.Errorf("port %s: no handler", cfg.Name)
	}
	c, err := cfg.prepared()
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	return &Server{handler: handler, readyFn: ready, log: log, listen: listenTCP, cfg: c, want: true,
		drains: map[*generation]struct{}{}}, nil
}

// Start opens a listener on every address and serves. A failure to bind any of them closes the others and returns
// the error.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if s.started {
		return fmt.Errorf("port %s: already started", s.cfg.Name)
	}
	s.warnPlain(s.cfg)
	if s.want {
		g, socks, err := s.open(s.cfg)
		if err != nil {
			return err
		}
		s.live, s.sockets = g, socks
		s.serving.Store(true)
	}
	s.started = true
	return nil
}

// SetServing opens or closes the listeners. With false, new connections are refused, idle connections are closed,
// and a request on a connection that is still open gets 503 with Retry-After. A connection that the system queued
// but the server has not accepted yet is reset. With true, the listeners open again; a failure to bind leaves the
// server closed and returns the error.
func (s *Server) SetServing(on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	s.want = on
	if !s.started {
		return nil
	}
	if on {
		if s.live != nil {
			return nil
		}
		g, socks, err := s.open(s.cfg)
		if err != nil {
			return err
		}
		s.live, s.sockets = g, socks
		s.serving.Store(true)
		return nil
	}
	if s.live == nil {
		return nil
	}
	s.serving.Store(false)
	// The sockets stop first, so that a connection they accepted reaches the generation before it retires.
	for _, sock := range s.sockets {
		sock.stop()
	}
	s.retire(s.live)
	s.live, s.sockets = nil, nil
	return nil
}

// Reload applies a new config. It opens the new listeners first and then closes the old ones; a listener on the same
// address and port is kept. A config that fails the check or a failure to bind changes nothing and returns the
// error. Requests on connections the server has accepted finish with the old settings; a connection that the system
// queued on a closed listener but the server has not accepted yet is reset.
func (s *Server) Reload(cfg Config) error {
	p, err := s.Prepare(cfg)
	if err != nil {
		return err
	}
	return p.Commit()
}

// Shutdown closes the listeners and idle connections, waits until the open requests finish or ctx ends, and then
// closes every connection that is left. It returns the error of ctx when it had to close connections.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.serving.Store(false)
	gens := make([]*generation, 0, len(s.drains)+1)
	if s.live != nil {
		gens = append(gens, s.live)
	}
	for g := range s.drains {
		gens = append(gens, g)
	}
	for _, sock := range s.sockets {
		sock.stop()
	}
	s.live, s.sockets = nil, nil
	s.mu.Unlock()

	errs := make([]error, len(gens))
	var wg sync.WaitGroup
	for i, g := range gens {
		wg.Go(func() { errs[i] = g.stop(ctx) })
	}
	wg.Wait()
	s.acceptors.Wait()
	return errors.Join(errs...)
}

// Addrs returns the address and port of every open listener, in the order of the config.
func (s *Server) Addrs() []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]netip.AddrPort, 0, len(s.sockets))
	for _, sock := range s.sockets {
		out = append(out, sock.addr)
	}
	return out
}

// ready is the answer of /readyz.
func (s *Server) ready() bool {
	return s.serving.Load() && (s.readyFn == nil || s.readyFn())
}

// open binds a socket for every address of cfg, reusing an open socket on the same address and port, and starts a
// generation on them. On a failure it closes only the sockets it bound. The caller holds s.mu.
func (s *Server) open(cfg Config) (*generation, []*socket, error) {
	socks, fresh, err := s.bind(cfg)
	if err != nil {
		return nil, nil, err
	}
	return s.serveOn(cfg, socks, fresh), socks, nil
}

// bind returns a socket for every address of cfg: an open socket on the same address and port, or a new one, which
// is also in fresh and takes no connection yet. On a failure it closes only the sockets it bound. The caller holds
// s.mu.
func (s *Server) bind(cfg Config) (socks, fresh []*socket, err error) {
	reuse := make(map[netip.AddrPort]*socket, len(s.sockets))
	for _, sock := range s.sockets {
		reuse[sock.addr] = sock
	}
	for _, a := range cfg.Addresses {
		if old, ok := reuse[netip.AddrPortFrom(a, cfg.Port)]; ok && cfg.Port != 0 {
			socks = append(socks, old)
			continue
		}
		sock, err := bind(s.listen, a, cfg.Port)
		if err != nil {
			closeSockets(fresh)
			return nil, nil, fmt.Errorf("port %s: %w", cfg.Name, err)
		}
		fresh = append(fresh, sock)
		socks = append(socks, sock)
	}
	return socks, fresh, nil
}

// closeSockets closes sockets that bind opened and that take no connection yet.
func closeSockets(fresh []*socket) {
	for _, f := range fresh {
		_ = f.ln.Close() // run has not started on it
	}
}

// serveOn starts taking connections on the fresh sockets and a generation of cfg on socks. The caller holds s.mu.
func (s *Server) serveOn(cfg Config, socks, fresh []*socket) *generation {
	for _, sock := range fresh {
		s.acceptors.Go(func() { sock.run(s.log) })
	}
	g := newGeneration(s, cfg, socks)
	g.start()
	return g
}

// retire closes the listeners and idle connections of a generation now. Its open connections finish in the
// background; Shutdown ends them at its deadline. The caller holds s.mu.
func (s *Server) retire(g *generation) {
	g.retire()
	for old := range s.drains {
		if old.isEmpty() {
			delete(s.drains, old)
		}
	}
	if !g.isEmpty() {
		s.drains[g] = struct{}{}
	}
}

// warnPlain logs the warning that the config reference asks for at every start and reload of a port without TLS.
func (s *Server) warnPlain(cfg Config) {
	if cfg.TLS == TLSOff {
		s.log.Warn("port serves plain HTTP: tokens, passwords, and session cookies cross the network in clear text",
			"port", cfg.Name)
	}
}
