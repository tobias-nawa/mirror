// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"net"
	"syscall"
)

// peerOf reads SO_PEERCRED: the user id and the process id that were in force when the caller connected (unix(7)).
func peerOf(c *net.UnixConn) (Peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var cred *syscall.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return Peer{}, err
	}
	if serr != nil {
		return Peer{}, serr
	}
	return peerFromIDs(cred.Uid, cred.Pid), nil
}
