// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"math"
	"net"

	"golang.org/x/sys/unix"
)

// peerOf reads LOCAL_PEERCRED, the effective user id of the caller, and LOCAL_PEERPID, its process id, at level
// SOL_LOCAL (sys/un.h of xnu; decision 0047).
func peerOf(c *net.UnixConn) (Peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var cred *unix.Xucred
	var pid int
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if serr == nil {
			pid, serr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		}
	}); err != nil {
		return Peer{}, err
	}
	if serr != nil {
		return Peer{}, serr
	}
	if pid < 0 || pid > math.MaxInt32 {
		return Peer{}, fmt.Errorf("the process id %d of the caller is out of range", pid)
	}
	return peerFromIDs(cred.Uid, int32(pid)), nil
}
