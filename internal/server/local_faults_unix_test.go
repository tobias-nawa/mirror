// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package server

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// staleSocket leaves a socket without a process in dir, as a crash does, and returns its path.
func staleSocket(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, socketName)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	_ = ln.Close()
	return path
}

func TestRemoveStaleFailsClosed(t *testing.T) {
	file := filepath.Join(shortDir(t), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A path below a file cannot be read: the start stops instead of taking it for a missing socket.
	if err := removeStale(filepath.Join(file, socketName), nil); err == nil || errors.Is(err, fs.ErrNotExist) ||
		!strings.Contains(err.Error(), "socket ") {
		t.Errorf("removeStale below a file = %v", err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root removes a socket from a folder without write rights")
	}
	dir := shortDir(t)
	path := staleSocket(t, dir)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	err := removeStale(path, func(string) bool { return false })
	if err == nil || !strings.Contains(err.Error(), "cannot remove the socket of a stopped mirror") {
		t.Errorf("removeStale in a folder without write rights = %v", err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("the socket is gone: %v", err)
	}
}

func TestListenInAMissingFolder(t *testing.T) {
	path := filepath.Join(shortDir(t), "none", socketName)
	if ln, err := listen(path, nil); ln != nil || err == nil || !strings.HasPrefix(err.Error(), "socket ") {
		t.Errorf("listen = %v, %v", ln, err)
	}
}

// TestLocalGroupOfAnotherAccount checks that a start with host.group set to a group the account is not a member of
// stops before the socket exists: the folder would otherwise keep a group that nobody chose.
func TestLocalGroupOfAnotherAccount(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may give a folder to any group")
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	groups = append(groups, os.Getegid(), os.Getgid())
	gid := 0
	for slices.Contains(groups, gid) {
		gid++
	}
	dir := filepath.Join(shortDir(t), "run")
	l, err := OpenLocal(LocalConfig{Dir: dir, Group: strconv.Itoa(gid), Handler: newRecorder(), CheckFolder: noCheck})
	if err == nil {
		_ = l.Close(t.Context())
	}
	if err == nil || !strings.Contains(err.Error(), "cannot set the group "+strconv.Itoa(gid)) {
		t.Errorf("OpenLocal with the group %d = %v", gid, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, socketName)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the socket exists after a refused start: %v", err)
	}
}
