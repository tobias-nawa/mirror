// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix && !linux && !darwin

package hostcall

import (
	"errors"
	"net"
)

// peerUID refuses: mirror reads the account of the peer only where decision 0047 names the source.
func peerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("this system has no source for the account of the peer")
}
