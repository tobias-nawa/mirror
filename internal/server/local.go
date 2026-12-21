// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

// MaxLocalCalls is the number of calls the local socket serves at once (docs/concepts/11-host-operation.md, Calls
// on the socket). Another connect gets the answer busy.
const MaxLocalCalls = 16

// lockName is the lock file in the socket folder. The process that holds it owns the folder: one mirror per socket
// folder (docs/concepts/11-host-operation.md, Checks at the start).
const lockName = "mirror.lock"

// errLocked is the reason when another process holds the lock file.
const errLocked = "another mirror uses this socket folder. Stop it first"

// closeWait bounds how long Close lets the calls in progress run before it closes their connections, whatever the
// context of the caller allows: a call that ignores the end of its context must not hold up a stop.
var closeWait = 10 * time.Second

// busyTime bounds the write of the busy answer, which the accept loop sends itself: a client that does not read
// must not stop the loop for longer.
const busyTime = time.Second

// LocalConfig is the local socket of the node: a Unix domain socket on Linux and macOS, a named pipe on Windows
// (decisions 0034 and 0047).
type LocalConfig struct {
	// Dir is the socket folder, an absolute path.
	Dir string
	// Group is host.group: a name, a number, or a SID. Empty means only the account mirror runs as.
	Group string
	// Handler serves each call.
	Handler LocalHandler
	// CheckFolder runs the checks of the start on the socket folder and its parents. Nil refuses the start.
	CheckFolder func(dir, group string) error
	// Answering reports whether a process answers on a socket that is left in the folder (Linux and macOS). Nil
	// counts every socket as answering.
	Answering func(path string) bool
	// Log nil means slog.Default().
	Log *slog.Logger
	// Stopped is called when an error stops the local socket until the next start, such as a pipe instance that
	// fails its check on Windows: the caller raises the alert local-socket-unavailable. Nil calls nothing.
	Stopped func()
}

// Peer is the operating system account of a caller, as the kernel reports it.
type Peer struct {
	// ID is the user id on Linux and macOS and the SID on Windows; IDKind is "uid" or "sid".
	ID, IDKind string
	// Name is the account name, empty when the system knows none.
	Name string
	PID  int
}

// LocalConn is one connection of the local socket. It carries one call.
type LocalConn interface {
	io.ReadWriter
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
	// Caller returns the account of the caller. On Windows the pipe names the sender of the last message read, so
	// call it after the request was read.
	Caller() (Peer, error)
}

// LocalHandler serves the calls of the local socket.
type LocalHandler interface {
	// ServeLocal serves one call. ctx ends when the local socket closes. The connection closes when it returns.
	ServeLocal(ctx context.Context, c LocalConn)
	// Busy answers a connect over MaxLocalCalls.
	Busy(c LocalConn)
}

// localConn is a LocalConn that the listener can close.
type localConn interface {
	LocalConn
	Close() error
}

// acceptor is the listener of one system.
type acceptor interface {
	// accept waits for the next client. errClosedLocal means the socket was closed; a *fatalError stops it.
	accept() (localConn, error)
	close() error
}

// errClosedLocal ends the accept loop after Close.
var errClosedLocal = errors.New("the local socket is closed")

// fatalError stops the local socket until the next start, as an instance of the pipe that fails its check does.
type fatalError struct{ err error }

func (e *fatalError) Error() string { return e.err.Error() }
func (e *fatalError) Unwrap() error { return e.err }

// Local is the open local socket.
type Local struct {
	cfg    LocalConfig
	log    *slog.Logger
	path   string
	lock   io.Closer
	acc    acceptor
	ctx    context.Context
	cancel context.CancelFunc
	sem    chan struct{}
	exited chan struct{}
	calls  sync.WaitGroup

	mu    sync.Mutex
	conns map[localConn]struct{}
	once  sync.Once
	err   error
}

// OpenLocal checks the socket folder, opens the local socket, and serves calls until Close.
func OpenLocal(cfg LocalConfig) (*Local, error) {
	if cfg.Handler == nil || cfg.CheckFolder == nil {
		return nil, errors.New("local socket: no handler or no check of the folder")
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	acc, path, lock, err := openAcceptor(cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &Local{cfg: cfg, log: cfg.Log, path: path, lock: lock, acc: acc, ctx: ctx, cancel: cancel,
		sem: make(chan struct{}, MaxLocalCalls), exited: make(chan struct{}), conns: map[localConn]struct{}{}}
	go l.run()
	return l, nil
}

// Path is the socket on Linux and macOS, and the file that names the pipe on Windows.
func (l *Local) Path() string { return l.path }

func (l *Local) run() {
	defer close(l.exited)
	var pause time.Duration
	for {
		c, err := l.acc.accept()
		var fatal *fatalError
		switch {
		case errors.Is(err, errClosedLocal):
			return
		case errors.As(err, &fatal):
			l.log.Error("the local socket stops until the next start", "category", "local-socket", "error", err)
			_ = l.acc.close()
			l.closeConns()
			if l.cfg.Stopped != nil {
				l.cfg.Stopped()
			}
			return
		case err != nil:
			pause = min(max(2*pause, 5*time.Millisecond), time.Second)
			l.log.Warn("accept failed on the local socket; retrying", "category", "local-socket", "error", err,
				"pause", pause)
			time.Sleep(pause)
			continue
		}
		pause = 0
		if l.take(c) {
			l.serve(c)
			continue
		}
		_ = c.SetWriteDeadline(time.Now().Add(busyTime))
		l.cfg.Handler.Busy(c)
		_ = c.Close()
	}
}

// overLimit is a connection that can only get the answer busy, such as the 17th instance of the pipe.
type overLimit interface{ overLimit() }

// take takes a slot for a call on c, or reports that c gets busy.
func (l *Local) take(c localConn) bool {
	if _, ok := c.(overLimit); ok {
		return false
	}
	select {
	case l.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

// serve runs one call on its own goroutine. The slot in sem is taken.
func (l *Local) serve(c localConn) {
	l.mu.Lock()
	l.conns[c] = struct{}{}
	l.mu.Unlock()
	l.calls.Go(func() {
		defer func() {
			l.mu.Lock()
			delete(l.conns, c)
			l.mu.Unlock()
			_ = c.Close()
			<-l.sem
		}()
		l.cfg.Handler.ServeLocal(l.ctx, c)
	})
}

// Close stops taking calls, lets the calls in progress finish until ctx ends or closeWait has passed, then closes
// their connections, removes the socket, or on Windows the file pipe, and releases the lock file last.
func (l *Local) Close(ctx context.Context) error {
	l.once.Do(func() {
		ctx, cancel := context.WithTimeout(ctx, closeWait)
		defer cancel()
		err := l.acc.close()
		<-l.exited
		done := make(chan struct{})
		go func() {
			l.calls.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			l.cancel()
			l.closeConns()
			<-done
			err = errors.Join(err, fmt.Errorf("local socket: calls cut off: %w", ctx.Err()))
		}
		l.cancel()
		err = errors.Join(err, removeLocal(l.path))
		if l.lock != nil {
			err = errors.Join(err, l.lock.Close())
		}
		l.err = err
	})
	return l.err
}

// closeConns closes the connections of the calls in progress.
func (l *Local) closeConns() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for c := range l.conns {
		_ = c.Close()
	}
}

// isClosed reports an error of a listener that was closed.
func isClosed(err error) bool { return errors.Is(err, net.ErrClosed) }
