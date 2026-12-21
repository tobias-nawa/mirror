// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"
)

// Pending is a change of a server whose new listeners are open and take no connection yet: the system queues the
// connections that arrive until Commit. Commit puts the change in force, Abort closes the listeners it opened and
// changes nothing. A reload of several ports prepares each of them first, so a port that cannot be opened changes
// none (docs/concepts/07-configuration.md, Reload).
type Pending struct {
	s   *Server
	cfg Config
	// start is set by PrepareStart: Commit starts the server.
	start bool
	// base is the generation in force at Prepare. Commit refuses when another one is in force by then.
	base *generation
	// bound is set when socks are the listeners of cfg; fresh are those that Prepare opened.
	bound bool
	socks []*socket
	fresh []*socket
	done  bool
}

// Prepare checks cfg and opens the listeners that it adds, as Reload does, without serving on them. A listener on
// the same address and port is kept. A config that fails the check or a failure to bind changes nothing and returns
// the error. On a server that is not started or does not serve, Commit only keeps cfg.
func (s *Server) Prepare(cfg Config) (*Pending, error) {
	c, err := cfg.prepared()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	p := &Pending{s: s, cfg: c, base: s.live}
	if !s.started || s.live == nil {
		return p, nil
	}
	if p.socks, p.fresh, err = s.bind(c); err != nil {
		return nil, fmt.Errorf("reload: %w", err)
	}
	p.bound = true
	return p, nil
}

// PrepareStart opens the listeners of a server that is not started, without serving on them; Commit starts it. A
// failure to bind any of them closes the others and returns the error.
func (s *Server) PrepareStart() (*Pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.closed:
		return nil, ErrClosed
	case s.started:
		return nil, fmt.Errorf("port %s: already started", s.cfg.Name)
	}
	p := &Pending{s: s, cfg: s.cfg, start: true}
	if s.want {
		socks, fresh, err := s.bind(s.cfg)
		if err != nil {
			return nil, err
		}
		p.socks, p.fresh, p.bound = socks, fresh, true
	}
	return p, nil
}

// Commit puts the change in force. New connections are served with the new config, and the listeners that it no
// longer names close; requests on connections the server has accepted finish with the old config. When the server
// was shut down or changed since Prepare, Commit closes the new listeners and returns the error.
func (p *Pending) Commit() error {
	s := p.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.done {
		return errors.New("server: the change was committed or aborted already")
	}
	p.done = true
	switch {
	case s.closed:
		closeSockets(p.fresh)
		return ErrClosed
	case p.start && s.started, !p.start && s.live != p.base:
		closeSockets(p.fresh)
		return fmt.Errorf("port %s: the server changed during the reload", s.cfg.Name)
	}
	s.warnPlain(p.cfg)
	if p.start {
		s.started = true
	}
	if !p.bound {
		s.cfg = p.cfg
		return nil
	}
	g := s.serveOn(p.cfg, p.socks, p.fresh)
	if s.live != nil {
		kept := make(map[*socket]bool, len(p.socks))
		for _, sock := range p.socks {
			kept[sock] = true
		}
		for _, sock := range s.sockets {
			if !kept[sock] {
				sock.stop()
			}
		}
		s.retire(s.live)
	}
	s.cfg, s.live, s.sockets = p.cfg, g, p.socks
	s.serving.Store(true)
	return nil
}

// Abort closes the listeners that Prepare opened and changes nothing. It does nothing after Commit.
func (p *Pending) Abort() {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	if p.done {
		return
	}
	p.done = true
	closeSockets(p.fresh)
}
