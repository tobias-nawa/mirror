// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package server

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// socketName is the socket in the socket folder.
const socketName = "mirror.sock"

// maxSocketPath bounds the path of the socket: sun_path holds 108 bytes on Linux (unix(7)) and 104 on macOS
// (sys/un.h of xnu), each with the closing zero byte; 100 leaves room on both.
const maxSocketPath = 100

// openAcceptor runs the checks of the start, sets the group and the mode of the folder, takes the lock file, removes
// a socket that no process answers on, and listens (docs/concepts/11-host-operation.md, Checks at the start).
func openAcceptor(cfg LocalConfig) (acceptor, string, io.Closer, error) {
	path := filepath.Join(cfg.Dir, socketName)
	if len(path) > maxSocketPath {
		return nil, "", nil, fmt.Errorf("socket folder %s: the path of the socket has %d bytes, at most %d. Set "+
			"host.socket_dir to a shorter path, such as /run/mirror", cfg.Dir, len(path), maxSocketPath)
	}
	gid, err := lookupGID(cfg.Group)
	if err != nil {
		return nil, "", nil, err
	}
	// systemd creates /run/mirror at each start; the default folder below the working directory is created here.
	if err := os.Mkdir(cfg.Dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, "", nil, fmt.Errorf("socket folder %s: %w", cfg.Dir, err)
	}
	if err := cfg.CheckFolder(cfg.Dir, cfg.Group); err != nil {
		return nil, "", nil, err
	}
	dirMode, sockMode := os.FileMode(0o700), os.FileMode(0o600)
	if gid >= 0 {
		dirMode, sockMode = 0o750, 0o660
		if err := os.Chown(cfg.Dir, -1, gid); err != nil {
			return nil, "", nil, fmt.Errorf("socket folder %s: cannot set the group %s: %w", cfg.Dir, cfg.Group, err)
		}
	}
	if err := os.Chmod(cfg.Dir, dirMode); err != nil {
		return nil, "", nil, fmt.Errorf("socket folder %s: cannot set the mode: %w", cfg.Dir, err)
	}
	lock, err := lockFolder(cfg.Dir)
	if err != nil {
		return nil, "", nil, err
	}
	ln, err := listen(path, cfg.Answering)
	if err != nil {
		_ = lock.Close()
		return nil, "", nil, err
	}
	// The folder keeps every other account out until the socket has its mode.
	err = os.Chmod(path, sockMode)
	if err == nil && gid >= 0 {
		err = os.Chown(path, -1, gid)
	}
	if err != nil {
		_ = ln.Close()
		_ = lock.Close()
		return nil, "", nil, fmt.Errorf("socket %s: cannot set the rights: %w", path, err)
	}
	return &unixAcceptor{ln: ln}, path, lock, nil
}

// listen removes a socket of a stopped mirror and listens on path. The caller holds the lock file.
func listen(path string, answering func(string) bool) (*net.UnixListener, error) {
	if err := removeStale(path, answering); err != nil {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("socket %s: %w", path, err)
	}
	return ln, nil
}

// lockFolder takes the lock file of the socket folder with flock(2) LOCK_EX|LOCK_NB and holds it until the returned
// file is closed, so a second mirror on the same folder stops before it touches the socket. The kernel drops the lock
// when the process ends, so a crash leaves no stale lock.
func lockFolder(dir string) (*os.File, error) {
	path := filepath.Join(dir, lockName)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, fmt.Errorf("socket folder %s: cannot open the lock file: %w", dir, err)
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file. Remove it", path)
	}
	fd := f.Fd()
	if err == nil && fd > math.MaxInt32 {
		err = fmt.Errorf("the descriptor %d of the lock file is out of range", fd)
	}
	if err == nil {
		err = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = errors.New(errLocked)
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("socket folder %s: %w", dir, err)
	}
	return f, nil
}

// removeStale removes a socket that a stopped mirror left behind. A socket with a process behind it is another
// mirror, and anything else is not a socket of mirror.
func removeStale(path string, answering func(string) bool) error {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("socket %s: %w", path, err)
	case info.Mode().Type() != fs.ModeSocket:
		return fmt.Errorf("socket %s: it exists and is not a socket. Remove it", path)
	case answering == nil || answering(path):
		return fmt.Errorf("socket %s: another mirror answers on it. Stop it first", path)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("socket %s: cannot remove the socket of a stopped mirror: %w", path, err)
	}
	return nil
}

// lookupGID resolves host.group: a number, or a name that user.LookupGroup knows (in /etc/group without cgo).
func lookupGID(group string) (int, error) {
	if group == "" {
		return -1, nil
	}
	id := group
	if _, err := strconv.ParseUint(group, 10, 31); err != nil {
		g, err := user.LookupGroup(group)
		if err != nil {
			return -1, fmt.Errorf("host.group %q: %w", group, err)
		}
		id = g.Gid
	}
	n, err := strconv.ParseUint(id, 10, 31)
	if err != nil {
		return -1, fmt.Errorf("host.group %q: the id %q is not a number below 2^31", group, id)
	}
	return int(n), nil
}

// removeLocal is a no-op on Linux and macOS: closing the listener removes the socket (net.UnixListener.SetUnlinkOnClose).
func removeLocal(string) error { return nil }

type unixAcceptor struct{ ln *net.UnixListener }

func (a *unixAcceptor) accept() (localConn, error) {
	c, err := a.ln.AcceptUnix()
	if err != nil {
		if isClosed(err) {
			return nil, errClosedLocal
		}
		return nil, err
	}
	uc := &unixConn{UnixConn: c}
	uc.peer, uc.perr = peerOf(c)
	return uc, nil
}

func (a *unixAcceptor) close() error { return a.ln.Close() }

// unixConn holds the account of the caller, read at accept: SO_PEERCRED and LOCAL_PEERCRED give the account that was
// in force at connect.
type unixConn struct {
	*net.UnixConn
	peer Peer
	perr error
}

// Caller adds the account name on the goroutine of the call: user.LookupId may read /etc/passwd or ask a directory
// service, which must not hold up the accept loop.
func (c *unixConn) Caller() (Peer, error) {
	if c.perr == nil && c.peer.Name == "" {
		if u, err := user.LookupId(c.peer.ID); err == nil {
			c.peer.Name = u.Username
		}
	}
	return c.peer, c.perr
}

// peerFromIDs builds a peer from its user id and process id; Caller adds the name.
func peerFromIDs(uid uint32, pid int32) Peer {
	return Peer{ID: strconv.FormatUint(uint64(uid), 10), IDKind: "uid", PID: int(pid)}
}
