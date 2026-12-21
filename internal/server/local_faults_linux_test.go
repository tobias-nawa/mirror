// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"net"
	"path/filepath"
	"testing"
)

// TestPeerOfAClosedConnection checks that no account is read from a closed socket: the call then has no caller,
// and the handler refuses it.
func TestPeerOfAClosedConnection(t *testing.T) {
	path := filepath.Join(shortDir(t), socketName)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if p, err := peerOf(c); err == nil {
		t.Errorf("peerOf of a closed connection = %+v", p)
	}
}
