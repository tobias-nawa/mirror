// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix && !linux && !darwin

package server

import (
	"errors"
	"net"
)

// peerOf refuses: mirror reads the account of a caller only where decision 0047 names the source, so every call is
// refused with caller-unknown.
func peerOf(*net.UnixConn) (Peer, error) {
	return Peer{}, errors.New("this system has no source for the account of the caller")
}
