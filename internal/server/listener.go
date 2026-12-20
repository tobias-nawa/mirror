// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"
)

// socket is one bound TCP listener. A single goroutine accepts on it and hands each connection to whichever
// generation is accepting, so a reload that keeps the address and port moves the socket to the new generation
// without closing it.
type socket struct {
	ln      net.Listener
	addr    netip.AddrPort
	conns   chan net.Conn // closed when run returns
	done    chan struct{} // closed when stop begins
	abandon chan struct{} // closed when no generation took a held connection in time
	exited  chan struct{} // closed when run returns
	once    sync.Once
}

// stopWait bounds how long stop waits for a generation to take the connection that run holds. A generation reads its
// socket in a loop and takes a connection within microseconds; the bound only guards against one that stopped
// reading, so that stop never hangs.
const stopWait = time.Second

// listenFunc opens a TCP listener. Server.listen is listenTCP; a test sets its own to make one address fail without
// a second process holding the port.
type listenFunc func(ctx context.Context, network, address string) (net.Listener, error)

func listenTCP(ctx context.Context, network, address string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, network, address)
}

// bind opens a socket on one address with listen. "tcp4" and "tcp6" keep the two families apart: "::" then covers
// IPv6 only, as the config reference says.
func bind(listen listenFunc, addr netip.Addr, port uint16) (*socket, error) {
	network := "tcp4"
	if addr.Is6() {
		network = "tcp6"
	}
	ln, err := listen(context.Background(), network, netip.AddrPortFrom(addr, port).String())
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", netip.AddrPortFrom(addr, port), err)
	}
	ta, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return nil, fmt.Errorf("listen on %s: not a TCP address", netip.AddrPortFrom(addr, port))
	}
	// A TCPAddr may hold an IPv4 address in its 16-byte form; Unmap keeps the key equal to the configured address.
	bound := netip.AddrPortFrom(ta.AddrPort().Addr().Unmap(), ta.AddrPort().Port())
	return &socket{ln: ln, addr: bound, conns: make(chan net.Conn), done: make(chan struct{}),
		abandon: make(chan struct{}), exited: make(chan struct{})}, nil
}

// run accepts connections until the socket stops. Errors that are not a stop are retried with a growing pause, as
// net/http does, so a lack of file descriptors does not end the listener. A connection that it accepted is handed to
// a generation even when the socket stops meanwhile: the client has an established connection and gets an answer.
func (s *socket) run(log *slog.Logger) {
	defer close(s.exited)
	defer close(s.conns)
	var pause time.Duration
	for {
		c, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			pause = min(max(2*pause, 5*time.Millisecond), time.Second)
			log.Warn("accept failed; retrying", "address", s.addr.String(), "error", err, "pause", pause)
			time.Sleep(pause)
			continue
		}
		pause = 0
		select {
		case s.conns <- c:
		case <-s.abandon:
			_ = c.Close()
			return
		}
	}
}

// stop closes the listener and waits until run has handed over the connection it holds, if any. Call it before the
// generation that reads the socket retires. A connection that the system has queued but run has not accepted yet is
// reset by the close; no listener can avoid that.
func (s *socket) stop() {
	s.once.Do(func() {
		close(s.done)
		_ = s.ln.Close()
		select {
		case <-s.exited:
		case <-time.After(stopWait):
			close(s.abandon)
			<-s.exited
		}
	})
}

// genListener is the net.Listener that one http.Server of one generation serves. Closing it stops the generation
// from taking connections; the socket stays open for the next generation.
type genListener struct {
	sock     *socket
	cfg      *Config
	log      *slog.Logger
	refusals *refusalLog
	closed   chan struct{}
	once     sync.Once
}

func newGenListener(sock *socket, cfg *Config, log *slog.Logger, refusals *refusalLog) *genListener {
	return &genListener{sock: sock, cfg: cfg, log: log, refusals: refusals, closed: make(chan struct{})}
}

// refusalLogInterval bounds the log lines about refused peers to one per 10 seconds, 8640 a day, however many
// connections a scan of the port opens.
const refusalLogInterval = 10 * time.Second

// refusalLog counts the connections refused because the peer is not a trusted proxy and writes at most one line per
// interval, with the count since the last line.
type refusalLog struct {
	mu    sync.Mutex
	last  time.Time
	count int
}

func (r *refusalLog) refused(log *slog.Logger, port string, peer netip.Addr) {
	r.mu.Lock()
	r.count++
	now := time.Now()
	if !r.last.IsZero() && now.Sub(r.last) < refusalLogInterval {
		r.mu.Unlock()
		return
	}
	n := r.count
	r.count, r.last = 0, now
	r.mu.Unlock()
	log.Warn("connections refused: the peer is not a trusted proxy", "port", port, "refused", n,
		"last_peer", peer.String())
}

// Accept returns the next connection of a peer that may connect, wrapped for the PROXY protocol when the port reads
// the client address from it.
func (l *genListener) Accept() (net.Conn, error) {
	for {
		var c net.Conn
		select {
		case conn, ok := <-l.sock.conns:
			if !ok {
				return nil, net.ErrClosed
			}
			c = conn
		case <-l.closed:
			return nil, net.ErrClosed
		}
		peer := peerAddr(c)
		if l.cfg.ClientAddress != FromPeer && !trusted(l.cfg.TrustedProxies, peer) {
			// Only the named proxies may connect when the client address comes from a proxy: a direct client
			// could otherwise write any address into the audit log.
			l.refusals.refused(l.log, l.cfg.Name, peer)
			_ = c.Close()
			continue
		}
		if l.cfg.ClientAddress == FromProxyProtocol {
			return &proxyConn{Conn: c, br: bufio.NewReader(c), peer: peer, port: l.cfg.Name, log: l.log}, nil
		}
		return c, nil
	}
}

func (l *genListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *genListener) Addr() net.Addr { return l.sock.ln.Addr() }

// peerAddr returns the address of the other end of a TCP connection, or the zero address.
func peerAddr(c net.Conn) netip.Addr {
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return ta.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

// proxyConn reads the PROXY protocol header before the first byte of TLS or HTTP. The header is read on the first
// Read, in the goroutine that serves the connection, under the deadline that net/http sets for the handshake or the
// request header, so a slow proxy cannot stall the accept loop.
type proxyConn struct {
	net.Conn
	br   *bufio.Reader
	peer netip.Addr
	port string
	log  *slog.Logger

	once   sync.Once
	client netip.Addr
	err    error
}

func (c *proxyConn) Read(b []byte) (int, error) {
	if _, err := c.clientAddr(); err != nil {
		return 0, err
	}
	return c.br.Read(b)
}

// clientAddr returns the client address from the header, reading the header first if needed.
func (c *proxyConn) clientAddr() (netip.Addr, error) {
	c.once.Do(c.readHeader)
	return c.client, c.err
}

func (c *proxyConn) readHeader() {
	h, err := readProxyHeader(c.br)
	if err != nil {
		c.err = fmt.Errorf("connection from %s closed: %w", c.peer, err)
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			c.log.Warn("PROXY protocol header refused", "port", c.port, "peer", c.peer.String(), "error", err)
		}
		_ = c.Conn.Close()
		return
	}
	c.client = c.peer
	if !h.local {
		c.client = h.source.Addr()
	}
}

// connInfo is what the handler needs to know about the connection of a request.
type connInfo struct {
	peer  netip.Addr
	proxy *proxyConn
}

type connInfoKey struct{}

// connContext stores the connection info for the handler. It is http.Server.ConnContext.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	info := &connInfo{peer: peerAddr(c)}
	if pc, ok := c.(*proxyConn); ok {
		info.peer, info.proxy = pc.peer, pc
	}
	return context.WithValue(ctx, connInfoKey{}, info)
}
