// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package hostcall

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path/filepath"
	"syscall"
	"time"
)

// open checks the socket folder, its parents, and the socket, connects, and checks the account of the server, before
// anything is sent (docs/concepts/11-host-operation.md, Which socket the client trusts).
func (c *Client) open(ctx context.Context) (conn, error) {
	dir, err := absFolder(c.Dir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, SocketName)
	owner, err := c.checkFolder(dir)
	if err != nil {
		return nil, c.openError(path, err)
	}
	info, err := lstat(path)
	if err != nil {
		return nil, c.openError(path, err)
	}
	o, ok := ownerOf(info)
	switch {
	case info.Mode()&fs.ModeSocket == 0:
		return nil, &RefusedError{Path: path, Reason: path + " is not a socket", Fix: fixRights}
	case !ok || o.uid != owner:
		return nil, &RefusedError{Path: path, Reason: fmt.Sprintf("the socket belongs to %s, the folder to %s",
			userName(o.uid), userName(owner)), Fix: fixRights}
	}
	uc, err := dialUnix(ctx, path, RequestTime)
	if err != nil {
		return nil, c.openError(path, err)
	}
	if err := checkServer(uc, owner); err != nil {
		_ = uc.Close()
		return nil, &RefusedError{Path: path, Reason: err.Error(), Fix: fixRights}
	}
	return uc, nil
}

// checkFolder runs the checks of the folder for the caller and returns the owner of the folder, the service user.
func (c *Client) checkFolder(dir string) (uint32, error) {
	caller, err := euid()
	if err != nil {
		return 0, err
	}
	gid, err := lookupGroup(c.Group)
	if err != nil {
		return 0, err
	}
	r := unixRule{mode: true, gid: gid}
	if !c.Configured {
		// The default folder lies below folders of users, so only the caller or root may have placed it.
		r.owners, r.parentOwners = []uint32{caller, rootUID}, []uint32{caller}
		r.ownerNames = "you or root"
		r.ownerFix = "Set host.socket_dir in the config file, or run the command in the folder that holds mirror-data."
	}
	return checkTree(dir, r)
}

// checkServer refuses a server whose account, as the kernel reports it for the connected socket, is not the owner of
// the socket folder.
func checkServer(uc *net.UnixConn, owner uint32) error {
	uid, err := peerUID(uc)
	if err != nil {
		return fmt.Errorf("cannot read the account of the server: %w", err)
	}
	if uid != owner {
		return fmt.Errorf("the server runs as %s, the folder belongs to %s", userName(uid), userName(owner))
	}
	return nil
}

// openError maps an error of the checks or the connect to the errors of Call.
func (c *Client) openError(path string, err error) error {
	var fe *FolderError
	switch {
	case errors.As(err, &fe):
		return &RefusedError{Path: path, Reason: fe.Reason, Fix: fe.Fix}
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ENOENT):
		return &NotRunningError{Path: path}
	case errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.EACCES):
		return &AccessError{Path: path, Group: c.Group}
	}
	return fmt.Errorf("cannot open %s: %w", path, err)
}

// dialUnix connects to the socket at path within timeout. The command and the probe of the start share it.
func dialUnix(ctx context.Context, path string, timeout time.Duration) (*net.UnixConn, error) {
	d := net.Dialer{Timeout: timeout}
	nc, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	uc, ok := nc.(*net.UnixConn)
	if !ok {
		_ = nc.Close()
		return nil, fmt.Errorf("cannot connect to %s: not a Unix domain socket", path)
	}
	return uc, nil
}

// Answering reports whether a process may still answer on the socket at path. The start uses it to tell a running
// mirror from a socket that a crash left behind. Only a refused connect (ECONNREFUSED) or a missing socket (ENOENT)
// proves that no process listens (unix(7), connect(2)); any other error, such as EAGAIN for a full backlog, counts
// as a live server, so the start fails closed.
func Answering(path string) bool {
	uc, err := dialUnix(context.Background(), path, time.Second)
	if err == nil {
		_ = uc.Close()
		return true
	}
	return !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, syscall.ENOENT)
}
