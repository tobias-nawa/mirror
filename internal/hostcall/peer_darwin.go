// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerUID returns the effective user id of the server from LOCAL_PEERCRED at level SOL_LOCAL of the connected
// socket (sys/un.h of xnu; decision 0047).
func peerUID(uc *net.UnixConn) (uint32, error) {
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	return cred.Uid, nil
}
