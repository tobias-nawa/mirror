// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/server"
)

type noCalls struct{}

func (noCalls) ServeLocal(context.Context, server.LocalConn) {}
func (noCalls) Busy(server.LocalConn)                        {}

// socketDir returns a socket folder whose parents pass the checks of the start. A temporary folder below /tmp fails
// them, because every account can write /tmp, and one on macOS lies below the link /var; the runtime folder of the
// user and the folder work/tmp of the repository come next.
func socketDir(t *testing.T) string {
	t.Helper()
	var bases []string
	if d, err := filepath.EvalSymlinks(t.TempDir()); err == nil {
		bases = append(bases, d)
	}
	parents := []string{os.Getenv("XDG_RUNTIME_DIR")}
	if wd, err := os.Getwd(); err == nil {
		parents = append(parents, filepath.Join(wd, "..", "..", "work", "tmp"))
	}
	for _, p := range parents {
		if p == "" || os.MkdirAll(p, 0o700) != nil {
			continue
		}
		if d, err := os.MkdirTemp(p, "s"); err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(d) })
			bases = append(bases, d)
		}
	}
	var reasons []error
	for _, b := range bases {
		dir := filepath.Join(b, "run")
		l, err := server.OpenLocal(server.LocalConfig{Dir: dir, Handler: noCalls{},
			CheckFolder: hostcall.CheckServerFolder, Answering: hostcall.Answering})
		if err != nil {
			reasons = append(reasons, err)
			continue
		}
		if err := l.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	t.Fatalf("no folder passes the checks of the socket folder: %v", reasons)
	return ""
}

func TestStatusOfARunningMirror(t *testing.T) {
	root := t.TempDir()
	dir := socketDir(t)
	path := testConfig(t, root, fmt.Sprintf("\n[host]\nsocket_dir = %q\n", filepath.ToSlash(dir)))
	r := startServe(t, path, newFakeRegistry(t), func(o *startOptions) { o.noLocal = false })

	var stdout, stderr bytes.Buffer
	if code := run([]string{"status", "--config", path}, &stdout, &stderr); code != exitOK {
		t.Fatalf("status = %d:\n%s\n%s", code, &stdout, &stderr)
	}
	for _, want := range []string{"node id     " + r.n.nodeID, "serving     ", "version     dev (unknown), up 0 minutes"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("status lacks %q:\n%s", want, &stdout)
		}
	}
	stdout.Reset()
	if code := run([]string{"status", "--config", path, "--json"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("status --json = %d: %s", code, &stderr)
	}
	var st hostcall.Status
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil || st.NodeID != r.n.nodeID {
		t.Errorf("status --json %s: %v", &stdout, err)
	}
	checkReady(t, path, st.Serving)
	if !strings.Contains(r.stderr.String(), "local call") || !strings.Contains(r.stderr.String(), "call=status") {
		t.Errorf("the server did not log the call:\n%s", r.stderr)
	}

	r.stop()
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"status", "--config", path}, &stdout, &stderr); code != hostcall.ExitNotRunning {
		t.Fatalf("status of a stopped mirror = %d:\n%s\n%s", code, &stdout, &stderr)
	}
	if !strings.HasPrefix(stdout.String(), "not running ") || !strings.Contains(stderr.String(), "mirror is not running") {
		t.Errorf("stdout %q, stderr %q", &stdout, &stderr)
	}
	stdout.Reset()
	if code := run([]string{"status", "--config", path, "--json"}, &stdout, &stderr); code != hostcall.ExitNotRunning ||
		!strings.Contains(stdout.String(), `"running":false`) {
		t.Errorf("status --json of a stopped mirror = %d: %s", code, &stdout)
	}
}

// checkReady runs mirror status --ready against a running mirror that serves or not.
func checkReady(t *testing.T, path string, serving bool) {
	t.Helper()
	want := hostcall.ExitAttention
	if serving {
		want = exitOK
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"status", "--config", path, "--ready"}, &stdout, &stderr); code != want {
		t.Errorf("status --ready of a mirror with serving %v = %d: %s", serving, code, &stderr)
	}
}

// TestReadyExit checks that --ready turns only the exit code 0 of a mirror that does not serve into 4.
func TestReadyExit(t *testing.T) {
	for _, c := range []struct {
		st    statusResult
		ready bool
		want  int
	}{
		{statusResult{exit: exitOK}, false, exitOK},
		{statusResult{exit: exitOK}, true, hostcall.ExitAttention},
		{statusResult{exit: exitOK, serving: true}, true, exitOK},
		{statusResult{exit: hostcall.ExitNotRunning}, true, hostcall.ExitNotRunning},
		{statusResult{exit: hostcall.ExitAttention, serving: true}, true, hostcall.ExitAttention},
	} {
		var stderr bytes.Buffer
		if got := readyExit(c.st, c.ready, &stderr); got != c.want {
			t.Errorf("%+v ready %v = %d, want %d", c.st, c.ready, got, c.want)
		}
	}
}

func TestStatusUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"status", "extra"}, &stdout, &stderr); code != exitUsage {
		t.Errorf("an argument: %d", code)
	}
	if code := run([]string{"status", "--config", filepath.Join(t.TempDir(), "none.toml")}, &stdout, &stderr); code != exitFail {
		t.Errorf("a missing config file: %d", code)
	}
}

func TestStatusRefusesAFolderOfLinks(t *testing.T) {
	dir := socketDir(t)
	// On Windows the client reads the file pipe before it checks the folder, and the closed server removed it.
	name := `\\.\pipe\mirror-` + strings.Repeat("0", 32)
	if err := os.WriteFile(filepath.Join(dir, hostcall.PipeFile), []byte(name), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(dir), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("cannot create a symbolic link: %v", err)
	}
	c := &hostcall.Client{Dir: link, Configured: true, Version: versionText()}
	var stdout, stderr bytes.Buffer
	if code := status(context.Background(), c, false, &stdout, &stderr).exit; code != exitFail ||
		!strings.Contains(stderr.String(), "symbolic link") {
		t.Errorf("status = %d: %s", code, &stderr)
	}
}

func TestUptime(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Second: "0 minutes", time.Minute: "1 minute", 90 * time.Minute: "90 minutes", 3 * time.Hour: "3 hours",
		12 * 24 * time.Hour: "12 days", 24 * time.Hour: "24 hours",
	} {
		if got := uptime(d); got != want {
			t.Errorf("uptime(%v) = %q, want %q", d, got, want)
		}
	}
	if got := printable("a\x1b[2Jb\u0085"); got != "a?[2Jb?" {
		t.Errorf("printable = %q", got)
	}
	if hostcall.Exit(errors.New("x")) != exitFail {
		t.Errorf("exit codes differ")
	}
}

// fakeLocalConn is a server.LocalConn whose writes are kept and whose caller is fixed.
type fakeLocalConn struct {
	bytes.Buffer
	peer server.Peer
	err  error
}

func (*fakeLocalConn) SetReadDeadline(time.Time) error  { return nil }
func (*fakeLocalConn) SetWriteDeadline(time.Time) error { return nil }
func (c *fakeLocalConn) Caller() (server.Peer, error)   { return c.peer, c.err }

func TestLocalAdapter(t *testing.T) {
	c := &fakeLocalConn{peer: server.Peer{ID: "1000", IDKind: "uid", Name: "ops", PID: 7}}
	got, err := localConn{c}.Caller()
	if err != nil || got != (hostcall.Caller{Name: "ops", ID: "1000", IDKind: "uid", PID: 7}) {
		t.Errorf("Caller = %+v, %v", got, err)
	}
	if _, err := (localConn{&fakeLocalConn{err: errors.New("no peer")}}).Caller(); err == nil {
		t.Errorf("the error of the peer was lost")
	}
	localHandler{h: &hostapi.Handler{}}.Busy(c)
	if !strings.Contains(c.String(), `"code":"busy"`) {
		t.Errorf("busy answer %q", c.String())
	}
}

func TestStatusOfABrokenAnswer(t *testing.T) {
	answer := func(items int) hostapi.Call {
		return hostapi.Call{Run: func(_ context.Context, _ hostapi.Request, out *hostapi.Out) (int, *hostcall.Error) {
			for range items {
				if err := out.Item(hostcall.Status{Node: "n"}); err != nil {
					return 0, &hostcall.Error{Code: hostcall.CodeInternal, Message: "write"}
				}
			}
			return hostcall.ExitOK, nil
		}}
	}
	for items, want := range map[int]string{0: "mirror sent no status", 2: "mirror sent more than one status"} {
		_, path := tokenMirror(t, map[string]hostapi.Call{hostcall.CallStatus: answer(items)})
		code, _, errOut := cli("status", "--config", path)
		if code == exitOK || !strings.Contains(errOut, want) {
			t.Errorf("%d items: status = %d, %q", items, code, errOut)
		}
	}
}
