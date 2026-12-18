// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
)

// generation is one http.Server with the listeners of one config. A reload or a change of the serving state starts
// a new generation and retires the old one, because the limits of an http.Server cannot change while it serves.
type generation struct {
	cfg       *Config
	srv       *http.Server
	listeners []*genListener
	served    sync.WaitGroup
	log       *slog.Logger

	mu      sync.Mutex
	open    int  // connections that are not closed
	retired bool // the listeners are closed
	empty   chan struct{}
}

func newGeneration(s *Server, cfg Config, socks []*socket) *generation {
	g := &generation{cfg: &cfg, log: s.log, empty: make(chan struct{})}
	g.srv = &http.Server{
		Handler:                      &front{srv: s, cfg: g.cfg, next: s.handler},
		MaxHeaderBytes:               cfg.Limits.MaxHeaderBytes,
		ReadHeaderTimeout:            cfg.Limits.ReadHeaderTimeout,
		ReadTimeout:                  cfg.Limits.ReadTimeout,
		WriteTimeout:                 cfg.Limits.WriteTimeout,
		IdleTimeout:                  cfg.Limits.IdleTimeout,
		ConnContext:                  connContext,
		ConnState:                    g.connState,
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	if cfg.GetCertificate != nil {
		g.srv.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: cfg.GetCertificate,
		}
	}
	for _, sock := range socks {
		g.listeners = append(g.listeners, newGenListener(sock, g.cfg, s.log))
	}
	return g
}

// start serves every listener in its own goroutine.
func (g *generation) start() {
	for _, l := range g.listeners {
		g.served.Go(func() {
			// The mode comes from the config: Serve sets srv.TLSConfig itself when it prepares HTTP/2.
			var err error
			if g.cfg.GetCertificate != nil {
				err = g.srv.ServeTLS(l, "", "")
			} else {
				err = g.srv.Serve(l)
			}
			// Serve ends with net.ErrClosed when retire closes the listener, and with ErrServerClosed on Shutdown.
			if !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				g.log.Error("server stopped", "port", g.cfg.Name, "address", l.sock.addr.String(), "error", err)
			}
		})
	}
}

// connState counts the open connections, so that a retired generation knows when it is empty.
func (g *generation) connState(_ net.Conn, st http.ConnState) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch st {
	case http.StateNew:
		g.open++
	case http.StateClosed, http.StateHijacked:
		g.open--
		g.checkEmpty()
	}
}

// checkEmpty closes g.empty once the generation is retired and has no connection left. The caller holds g.mu.
func (g *generation) checkEmpty() {
	if !g.retired || g.open > 0 {
		return
	}
	select {
	case <-g.empty:
	default:
		close(g.empty)
	}
}

// retire stops taking connections, closes the idle ones, and turns keep-alive off, so that every open connection
// closes after its next response. A request on an open connection is still served; the handler answers 503 when the
// port may not serve. Shutdown does not fit here: it drops a request that arrives after it started, with no
// response.
func (g *generation) retire() {
	for _, l := range g.listeners {
		_ = l.Close()
	}
	g.served.Wait()
	g.srv.SetKeepAlivesEnabled(false)
	g.mu.Lock()
	g.retired = true
	g.checkEmpty()
	g.mu.Unlock()
}

// isEmpty reports whether a retired generation has no connection left.
func (g *generation) isEmpty() bool {
	select {
	case <-g.empty:
		return true
	default:
		return false
	}
}

// stop closes the listeners and idle connections, lets the open requests finish until ctx ends, and then closes
// every connection that is left.
func (g *generation) stop(ctx context.Context) error {
	err := g.srv.Shutdown(ctx)
	if err != nil {
		_ = g.srv.Close()
	}
	g.served.Wait()
	return err
}
