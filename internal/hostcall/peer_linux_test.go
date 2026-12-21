// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"net"
	"path/filepath"
	"testing"
)

// TestPeerUIDOfAClosedConnection checks that the account of the server is not read from a socket that is closed:
// checkServer then refuses, and the client sends nothing.
func TestPeerUIDOfAClosedConnection(t *testing.T) {
	dir := safeDir(t, serverCheck)
	fakeServer(t, dir)
	nc, err := net.Dial("unix", filepath.Join(dir, SocketName))
	if err != nil {
		t.Fatal(err)
	}
	uc := nc.(*net.UnixConn)
	_ = uc.Close()
	uid, _ := euid()
	if _, err := peerUID(uc); err == nil {
		t.Errorf("peerUID of a closed connection passed")
	}
	if err := checkServer(uc, uid); err == nil {
		t.Errorf("checkServer of a closed connection passed")
	}
}
