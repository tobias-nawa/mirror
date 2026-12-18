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
	"sync/atomic"
	"time"
)

// generation is one http.Server with the listeners of one config. A reload or a change of the serving state starts
// a new generation and retires the old one, because the limits of an http.Server cannot change while it serves.
type generation struct {
	cfg       *Config
	srv       *http.Server
	listeners []*genListener
	served    sync.WaitGroup
	log       *slog.Logger

	// retired is set when the listeners close. The handler then closes the connection after every response.
	retired atomic.Bool

	mu    sync.Mutex
	conns map[net.Conn]http.ConnState // the last state of every open connection
	drain *time.Timer                 // closes what is left of a retired generation
	empty chan struct{}
}

func newGeneration(s *Server, cfg Config, socks []*socket) *generation {
	g := &generation{cfg: &cfg, log: s.log, conns: map[net.Conn]http.ConnState{}, empty: make(chan struct{})}
	g.srv = &http.Server{
		Handler:                      &front{srv: s, gen: g, cfg: g.cfg, next: s.handler},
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
		g.listeners = append(g.listeners, newGenListener(sock, g.cfg, s.log, &s.refusals))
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

// connState keeps the last state of every connection, so that retire can close the idle ones, HTTP/2 included, and
// a retired generation knows when it is empty. A connection that turns idle later is not closed here: an HTTP/2
// connection that a "Connection: close" response put into graceful shutdown closes itself one second after its last
// stream, and closing it at once can turn the last response into a TCP reset.
func (g *generation) connState(c net.Conn, st http.ConnState) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch st {
	case http.StateClosed, http.StateHijacked:
		delete(g.conns, c)
		g.checkEmpty()
	default:
		g.conns[c] = st
	}
}

// closeRaw closes the TCP connection under a TLS connection without the close_notify alert, which would wait for a
// writer that holds the connection.
func closeRaw(c net.Conn) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	_ = c.Close()
}

// checkEmpty closes g.empty once the generation is retired and has no connection left. The caller holds g.mu.
func (g *generation) checkEmpty() {
	if !g.retired.Load() || len(g.conns) > 0 {
		return
	}
	select {
	case <-g.empty:
	default:
		close(g.empty)
		if g.drain != nil {
			g.drain.Stop()
		}
	}
}

// retire stops taking connections and closes the idle ones, HTTP/1 and HTTP/2. A request on a connection that is
// still open is served, and its response closes the connection: HTTP/1 by keep-alive off and "Connection: close",
// HTTP/2 by the GOAWAY that net/http sends for "Connection: close". The handler answers 503 when the port may not
// serve. Shutdown does not fit here: it drops a request that arrives after it started, with no response.
//
// What is left is closed after the drain time: the longer of the read and the write timeout, by which every request
// that started before the retirement has ended.
func (g *generation) retire() {
	for _, l := range g.listeners {
		_ = l.Close()
	}
	g.served.Wait()
	g.retired.Store(true)
	g.srv.SetKeepAlivesEnabled(false)
	g.mu.Lock()
	defer g.mu.Unlock()
	for c, st := range g.conns {
		if st == http.StateIdle {
			closeRaw(c)
		}
	}
	g.drain = time.AfterFunc(max(g.cfg.Limits.ReadTimeout, g.cfg.Limits.WriteTimeout), func() { _ = g.srv.Close() })
	g.checkEmpty()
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
