// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package server

import (
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func dialLocal(t *testing.T, l *Local) io.ReadWriteCloser {
	t.Helper()
	c, err := net.Dial("unix", l.Path())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// dialBusy connects over the limit; the backlog of the socket takes the connect.
func dialBusy(t *testing.T, l *Local) io.ReadWriteCloser { return dialLocal(t, l) }

// checkNameHeld has nothing to check on Linux and macOS: the socket stays bound while the listener is open.
func checkNameHeld(*testing.T, *Local) {}

func checkPeer(t *testing.T, p Peer, err error) {
	t.Helper()
	if err != nil || p.IDKind != "uid" || p.ID != strconv.Itoa(os.Geteuid()) || p.PID != os.Getpid() {
		t.Errorf("caller %+v, %v; want uid %d, pid %d", p, err, os.Geteuid(), os.Getpid())
	}
}

func modeOf(t *testing.T, path string) (os.FileMode, uint32) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm(), info.Sys().(*syscall.Stat_t).Gid
}

func TestLocalRights(t *testing.T) {
	dir := filepath.Join(shortDir(t), "run")
	l := openTestLocal(t, dir, newRecorder())
	if m, _ := modeOf(t, dir); m != 0o700 {
		t.Errorf("folder mode %04o, want 0700", m)
	}
	if m, _ := modeOf(t, l.Path()); m != 0o600 {
		t.Errorf("socket mode %04o, want 0600", m)
	}
	gdir := filepath.Join(shortDir(t), "run")
	gid := os.Getgid()
	gl, err := OpenLocal(LocalConfig{Dir: gdir, Group: strconv.Itoa(gid), Handler: newRecorder(), CheckFolder: noCheck})
	if err != nil {
		t.Fatal(err)
	}
	defer gl.Close(t.Context())
	if m, g := modeOf(t, gdir); m != 0o750 || int(g) != gid {
		t.Errorf("folder mode %04o group %d, want 0750 and %d", m, g, gid)
	}
	if m, g := modeOf(t, gl.Path()); m != 0o660 || int(g) != gid {
		t.Errorf("socket mode %04o group %d, want 0660 and %d", m, g, gid)
	}
}

func TestLocalStartChecks(t *testing.T) {
	long := filepath.Join(shortDir(t), strings.Repeat("d", 100))
	stale := shortDir(t)
	if ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(stale, socketName), Net: "unix"}); err == nil {
		ln.SetUnlinkOnClose(false)
		_ = ln.Close()
	} else {
		t.Fatal(err)
	}
	file := shortDir(t)
	if err := os.WriteFile(filepath.Join(file, socketName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, dir, group string
		answering        func(string) bool
		want             string
	}{
		{"long path", long, "", nil, "at most 100"},
		{"unknown group", shortDir(t), "no-such-group-of-mirror", nil, "host.group"},
		{"another mirror", stale, "", func(string) bool { return true }, "another mirror answers"},
		{"no probe", stale, "", nil, "another mirror answers"},
		{"not a socket", file, "", nil, "is not a socket"},
		{"missing parent", filepath.Join(shortDir(t), "a", "b"), "", nil, "socket folder"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l, err := OpenLocal(LocalConfig{Dir: c.dir, Group: c.group, Handler: newRecorder(), CheckFolder: noCheck,
				Answering: c.answering})
			if err == nil {
				_ = l.Close(t.Context())
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("OpenLocal = %v, want %q", err, c.want)
			}
		})
	}
	l := openTestLocal(t, stale, newRecorder())
	if _, err := net.Dial("unix", l.Path()); err != nil {
		t.Errorf("the socket of a stopped mirror was not replaced: %v", err)
	}
}

func TestLookupGID(t *testing.T) {
	for _, c := range []struct {
		in   string
		want int
		ok   bool
	}{{"", -1, true}, {"42", 42, true}, {"no-such-group-of-mirror", -1, false}} {
		if got, err := lookupGID(c.in); got != c.want || (err == nil) != c.ok {
			t.Errorf("lookupGID(%q) = %d, %v", c.in, got, err)
		}
	}
}

func TestLookupGIDByName(t *testing.T) {
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Skipf("the group of this process has no name: %v", err)
	}
	if got, err := lookupGID(g.Name); err != nil || got != os.Getgid() {
		t.Errorf("lookupGID(%q) = %d, %v", g.Name, got, err)
	}
}

func TestCallerNamesTheAccount(t *testing.T) {
	uid := strconv.Itoa(os.Getuid())
	u, err := user.LookupId(uid)
	if err != nil {
		t.Skipf("this account has no name: %v", err)
	}
	c := &unixConn{peer: peerFromIDs(uint32(os.Getuid()), int32(os.Getpid()))}
	if c.peer.Name != "" {
		t.Errorf("the accept looked up the name")
	}
	if p, err := c.Caller(); err != nil || p.Name != u.Username {
		t.Errorf("Caller = %+v, %v; want %s", p, err, u.Username)
	}
}

func TestLockFileRefusesALink(t *testing.T) {
	dir := shortDir(t)
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(dir, lockName)); err != nil {
		t.Fatal(err)
	}
	if _, err := lockFolder(dir); err == nil {
		t.Errorf("a lock file that is a symbolic link was opened")
	}
	fifo := shortDir(t)
	if err := syscall.Mkfifo(filepath.Join(fifo, lockName), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if _, err := lockFolder(fifo); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a lock file that is a FIFO: %v", err)
	}
}
