// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeListener is a listener whose Accept fails a number of times before it hands out its connections, as a
// process out of file descriptors does. After the connections it waits for Close.
type fakeListener struct {
	addr   net.Addr
	fails  int
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
	shut   atomic.Bool
}

func newFakeListener(addr net.Addr, fails int, conns ...net.Conn) *fakeListener {
	l := &fakeListener{addr: addr, fails: fails, conns: make(chan net.Conn, len(conns)), closed: make(chan struct{})}
	for _, c := range conns {
		l.conns <- c
	}
	return l
}

func (l *fakeListener) Accept() (net.Conn, error) {
	if l.fails > 0 {
		l.fails--
		return nil, errors.New("too many open files")
	}
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *fakeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	l.shut.Store(true)
	return nil
}

func (l *fakeListener) Addr() net.Addr { return l.addr }

func TestBindRefusesAnAddressThatIsNotTCP(t *testing.T) {
	ln := newFakeListener(&net.UnixAddr{Name: "s", Net: "unix"}, 0)
	listen := func(context.Context, string, string) (net.Listener, error) { return ln, nil }
	sock, err := bind(listen, loopback, 0)
	if sock != nil || err == nil || !strings.Contains(err.Error(), "not a TCP address") {
		t.Errorf("bind = %v, %v; want the refusal of an address that is not TCP", sock, err)
	}
	if !ln.shut.Load() {
		t.Errorf("the refused listener stays open")
	}
}

// TestSocketRetriesAFailedAccept checks that a failed accept does not end the listener: it logs, waits, and hands
// out the next connection.
func TestSocketRetriesAFailedAccept(t *testing.T) {
	client, srv := net.Pipe()
	defer client.Close()
	ln := newFakeListener(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, 2, srv)
	sock, err := bind(func(context.Context, string, string) (net.Listener, error) { return ln, nil }, loopback, 1)
	if err != nil {
		t.Fatal(err)
	}
	var log logBuffer
	go sock.run(log.logger())
	defer sock.stop()
	select {
	case c := <-sock.conns:
		if c != srv {
			t.Errorf("the socket handed out %v, want the accepted connection", c)
		}
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("no connection after two failed accepts")
	}
	if n := strings.Count(log.String(), "accept failed; retrying"); n != 2 {
		t.Errorf("%d warnings of a failed accept, want 2; log:\n%s", n, log.String())
	}
}

func TestPeerAddrOfAConnectionThatIsNotTCP(t *testing.T) {
	client, srv := net.Pipe()
	defer client.Close()
	defer srv.Close()
	if got := peerAddr(srv); got.IsValid() {
		t.Errorf("peerAddr of a pipe = %v, want the zero address", got)
	}
}

// overLimitConn is a connection that the system marks as over the limit, as the 17th instance of the pipe.
type overLimitConn struct{ net.Conn }

func (overLimitConn) Caller() (Peer, error) { return Peer{}, nil }
func (overLimitConn) overLimit()            {}

func TestTakeRefusesAConnectionOverTheLimit(t *testing.T) {
	client, srv := net.Pipe()
	defer client.Close()
	defer srv.Close()
	l := &Local{sem: make(chan struct{}, 1)}
	if l.take(overLimitConn{Conn: srv}) {
		t.Errorf("a connection over the limit took a slot")
	}
	if len(l.sem) != 0 {
		t.Errorf("%d slots taken, want none", len(l.sem))
	}
}
