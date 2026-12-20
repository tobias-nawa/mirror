// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"net"
	"syscall"
)

// peerUID returns the user id of the server from SO_PEERCRED of the connected socket: on the client end it holds
// the credentials of the process that called listen (unix(7)).
func peerUID(uc *net.UnixConn) (uint32, error) {
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	return cred.Uid, nil
}
