// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package hostcall

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeServer answers every connection with frames.
func fakeServer(t *testing.T, dir string, frames ...any) {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(dir, SocketName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if _, err := ReadFrame(c, MaxRequest); err == nil {
				for _, f := range frames {
					_ = WriteFrame(c, f, MaxAnswer)
				}
			}
			_ = c.Close()
		}
	}()
}

func call(c *Client) (int, []string, error) {
	var items []string
	exit, err := c.Call(context.Background(), CallStatus, nil, false, func(raw json.RawMessage) error {
		items = append(items, string(raw))
		return nil
	})
	return exit, items, err
}

func TestClientCall(t *testing.T) {
	item, _ := ItemFrame(Status{Node: "n1"})
	for _, c := range []struct {
		name   string
		frames []any
		exit   int
		items  int
		err    string
	}{
		{"status", []any{ProgressFrame(0, 0), item, EndFrame(0, nil)}, 0, 1, ""},
		{"attention", []any{EndFrame(ExitAttention, nil)}, ExitAttention, 0, ""},
		{"version mismatch", []any{EndFrame(1, &Error{Code: CodeVersionMismatch, Message: "mirror 2 runs"})}, 1, 0,
			"mirror 2 runs"},
		{"restart needed", []any{EndFrame(3, &Error{Code: CodeRestartNeeded, Message: "restart"})}, 3, 0, "restart"},
		{"no end frame", []any{item}, 1, 1, "closed the connection"},
		{"broken frame", []any{map[string]any{"frame": "end"}}, 1, 0, "not valid"},
		{"unknown field", []any{map[string]any{"frame": "end", "exit": 0, "x": 1}}, 1, 0, "not valid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := safeDir(t, serverCheck)
			fakeServer(t, dir, c.frames...)
			exit, items, err := call(&Client{Dir: dir, Configured: true, Version: testVersion})
			if exit != c.exit || len(items) != c.items || (c.err == "") != (err == nil) ||
				(err != nil && !strings.Contains(err.Error(), c.err)) {
				t.Errorf("Call = %d, %v, %v", exit, items, err)
			}
		})
	}
}

func TestClientNoSocket(t *testing.T) {
	dir := safeDir(t, serverCheck)
	_, _, err := call(&Client{Dir: dir, Configured: true})
	var nr *NotRunningError
	if !errors.As(err, &nr) || Exit(err) != ExitNotRunning || !strings.Contains(err.Error(), "mirror is not running") {
		t.Errorf("Call = %v", err)
	}
}

func TestClientNoFolder(t *testing.T) {
	dir := safeDir(t, serverCheck)
	if _, _, err := call(&Client{Dir: filepath.Join(dir, "none"), Configured: true}); Exit(err) != ExitNotRunning {
		t.Errorf("Call = %v", err)
	}
}

func TestAnsweringFailsClosed(t *testing.T) {
	dir := safeDir(t, serverCheck)
	if Answering(filepath.Join(dir, "none")) {
		t.Errorf("Answering is true for a missing socket")
	}
	// A path longer than sun_path fails with EINVAL, which proves nothing about a process: count it as live.
	if !Answering(filepath.Join(dir, strings.Repeat("s", 200))) {
		t.Errorf("Answering is false for an error other than ECONNREFUSED or ENOENT")
	}
}

func TestClientSocketWithoutAProcess(t *testing.T) {
	dir := safeDir(t, serverCheck)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, SocketName), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	_ = ln.Close()
	if Answering(filepath.Join(dir, SocketName)) {
		t.Errorf("Answering is true for a socket without a process")
	}
	if _, _, err := call(&Client{Dir: dir, Configured: true}); Exit(err) != ExitNotRunning {
		t.Errorf("Call = %v", err)
	}
}

func TestClientNotASocket(t *testing.T) {
	dir := safeDir(t, serverCheck)
	if err := os.WriteFile(filepath.Join(dir, SocketName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var re *RefusedError
	if _, _, err := call(&Client{Dir: dir, Configured: true}); !errors.As(err, &re) || Exit(err) != ExitFail ||
		!strings.Contains(err.Error(), "is not a socket") {
		t.Errorf("Call = %v", err)
	}
}

func TestClientFolderOpenToTheGroup(t *testing.T) {
	dir := safeDir(t, serverCheck)
	fakeServer(t, dir, EndFrame(0, nil))
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, _, err := call(&Client{Dir: dir, Configured: true}); !strings.HasPrefix(err.Error(), "refused ") ||
		!strings.Contains(err.Error(), "mode 0750") {
		t.Errorf("Call = %v", err)
	}
}

func TestClientDefaultFolderOfAnotherOwner(t *testing.T) {
	dir := safeDir(t, serverCheck)
	r := unixRule{owners: []uint32{rootUID}, ownerNames: "you or root", ownerFix: "Set host.socket_dir."}
	if os.Geteuid() == 0 {
		t.Skip("root owns the folder")
	}
	if _, err := checkTree(dir, r); err == nil || !strings.Contains(err.Error(), "not to you or root") {
		t.Errorf("checkTree = %v", err)
	}
}

func TestClientNoAccess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root passes every mode")
	}
	dir := safeDir(t, serverCheck)
	fakeServer(t, dir, EndFrame(0, nil))
	if err := os.Chmod(filepath.Join(dir, SocketName), 0o400); err != nil {
		t.Fatal(err)
	}
	var ae *AccessError
	_, _, err := call(&Client{Dir: dir, Configured: true, Group: ""})
	if !errors.As(err, &ae) || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("Call = %v", err)
	}
	ae.Group = "mirror-operators"
	if !strings.Contains(ae.Error(), "Ask for membership in the group mirror-operators") {
		t.Errorf("message %q", ae.Error())
	}
}

func TestClientServerOfAnotherAccount(t *testing.T) {
	dir := safeDir(t, serverCheck)
	fakeServer(t, dir)
	nc, err := net.Dial("unix", filepath.Join(dir, SocketName))
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	uid, _ := euid()
	if err := checkServer(nc.(*net.UnixConn), uid); err != nil {
		t.Errorf("checkServer of this account: %v", err)
	}
	if err := checkServer(nc.(*net.UnixConn), uid+1); err == nil || !strings.Contains(err.Error(), "the server runs as") {
		t.Errorf("checkServer of another account: %v", err)
	}
}

func TestClientCanceled(t *testing.T) {
	dir := safeDir(t, serverCheck)
	ln, err := net.Listen("unix", filepath.Join(dir, SocketName))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(time.Second)
			_ = c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	c := &Client{Dir: dir, Configured: true}
	if _, err := c.Call(ctx, CallStatus, map[string]int{"a": 1}, false, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Call = %v", err)
	}
	if _, err := c.Call(ctx, CallStatus, func() {}, false, nil); err == nil {
		t.Errorf("arguments without a JSON form were sent")
	}
}

func TestExit(t *testing.T) {
	for _, c := range []struct {
		err  error
		want int
	}{
		{nil, ExitOK}, {&NotRunningError{}, ExitNotRunning}, {&Error{Code: CodeRestartNeeded}, ExitRestart},
		{errors.New("x"), ExitFail}, {&RefusedError{}, ExitFail},
	} {
		if got := Exit(c.err); got != c.want {
			t.Errorf("Exit(%v) = %d", c.err, got)
		}
	}
}

func TestClientDefaultFolder(t *testing.T) {
	dir := safeDir(t, serverCheck)
	fakeServer(t, dir, EndFrame(0, nil))
	if !Answering(filepath.Join(dir, SocketName)) {
		t.Errorf("Answering is false for a socket with a process")
	}
	if exit, _, err := call(&Client{Dir: dir}); exit != 0 || err != nil {
		t.Errorf("Call in a folder of the caller = %d, %v", exit, err)
	}
	if _, _, err := call(&Client{Dir: dir, Group: "no-such-group-of-mirror"}); err == nil ||
		!strings.Contains(err.Error(), "host.group") {
		t.Errorf("Call with an unknown group = %v", err)
	}
	if _, _, err := call(&Client{}); err == nil {
		t.Errorf("Call without a folder passed")
	}
}

func TestLookupGroupByName(t *testing.T) {
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Skipf("the group of this process has no name: %v", err)
	}
	if got, err := lookupGroup(g.Name); err != nil || got != int64(os.Getgid()) {
		t.Errorf("lookupGroup(%q) = %d, %v", g.Name, got, err)
	}
}
