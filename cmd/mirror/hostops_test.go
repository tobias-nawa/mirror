// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/store"
)

// TestExportRefusedOnTheServer: the server refuses what the command refuses, for a client that skips its checks: a
// user and a token together, and a time outside the years of the audit log.
func TestExportRefusedOnTheServer(t *testing.T) {
	t.Parallel()
	h := newHostTest(t)
	ops := h.r.n.hostOps()
	year0 := time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC)
	noEmit := func(hostcall.AuditLine) error { return nil }
	for _, c := range []struct {
		name string
		args hostcall.AuditExportArgs
		want string
	}{
		{"user and token", hostcall.AuditExportArgs{User: "carol", Token: h.tokenID}, "not both"},
		{"year 0", hostcall.AuditExportArgs{Since: &year0}, "a filter is not valid"},
	} {
		err := ops.ExportAudit(context.Background(), localCaller, c.args, noEmit)
		if err == nil || err.Code != hostcall.CodeInvalid || !strings.Contains(err.Message, c.want) {
			t.Errorf("%s: %+v", c.name, err)
		}
	}
	for _, args := range [][]string{{"--since", "0000-06-01T00:00:00Z"}, {"--until", "0001-01-01T00:30:00+01:00"}} {
		if _, errOut := h.run(exitUsage, append([]string{"audit", "export"}, args...)...); !strings.Contains(errOut,
			"is RFC 3339") {
			t.Errorf("%v: %q", args, errOut)
		}
	}
}

// TestExportClientLeft: a client that leaves during an export is logged as information, not as a failure of the
// database.
func TestExportClientLeft(t *testing.T) {
	t.Parallel()
	h := newHostTest(t)
	err := h.r.n.hostOps().ExportAudit(context.Background(), localCaller, hostcall.AuditExportArgs{},
		func(hostcall.AuditLine) error { return errors.New("broken pipe") })
	if err == nil {
		t.Fatal("the export passed without its client")
	}
	log := h.r.stderr.String()
	if !strings.Contains(log, "client left") || strings.Contains(log, "level=ERROR") {
		t.Errorf("server log:\n%s", log)
	}
}

// TestSessionListOfManyUsers: more users with a session than one read of names takes are listed with their names.
func TestSessionListOfManyUsers(t *testing.T) {
	t.Parallel()
	h := newHostTest(t)
	ctx := context.Background()
	now := time.Now()
	const many = store.MaxNameIDs + 1
	err := h.r.n.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		for i := range many {
			name := fmt.Sprintf("user-%d", i)
			id, err := a.CreateUser(ctx, store.User{Name: name, Role: "reader", Kind: store.UserLocal,
				PasswordHash: store.PasswordHash("$hash$" + name), CreatedAt: now})
			if err != nil {
				return err
			}
			err = a.CreateSession(ctx, store.Session{IDSHA256: sha256.Sum256([]byte(name)), UserID: id, Port: "user",
				CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := h.run(exitOK, "session", "list", "--json")
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != many+1 {
		t.Fatalf("%d sessions, want %d", len(lines), many+1)
	}
	for _, line := range lines {
		var s hostcall.SessionInfo
		if err := json.Unmarshal([]byte(line), &s); err != nil || strings.HasPrefix(s.User.Name, "user:") {
			t.Fatalf("session %s: %v", line, err)
		}
	}
}

// sendItems is a call that sends items as they are.
func sendItems(items ...any) hostapi.Call {
	return hostapi.Call{Run: func(_ context.Context, _ hostapi.Request, out *hostapi.Out) (int,
		*hostcall.Error) {
		for _, it := range items {
			if err := out.Item(it); err != nil {
				return 0, &hostcall.Error{Code: hostcall.CodeInternal, Message: "send"}
			}
		}
		return hostcall.ExitOK, nil
	}}
}

// TestHostOddAnswers: an answer that is not what the call sends ends the command with 1, and prints none of it.
func TestHostOddAnswers(t *testing.T) {
	t.Parallel()
	ref := hostcall.SessionEnded{Ref: "0123456789abcdef"}
	_, path := tokenMirror(t, map[string]hostapi.Call{
		hostcall.CallSessionList: sendItems(map[string]string{"ref": "1", "cookie": "x"}),
		hostcall.CallAuditExport: sendItems(map[string]string{"cookie": "x"}),
		hostcall.CallSessionEnd:  sendItems(ref, ref),
		hostcall.CallStatus:      sendItems(),
	})
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"session", "list"}, "a session that is not valid"},
		{[]string{"audit", "export"}, "a line of the audit log that is not valid"},
		{[]string{"session", "end", "--yes", "0123456789abcdef"}, "more than one answer"},
		{[]string{"status"}, "mirror sent no status"},
	} {
		code, out, errOut := cli(append(c.args, "--config", path)...)
		if code != exitFail || strings.Contains(out, "cookie") || !strings.Contains(errOut, c.want) {
			t.Errorf("%v = %d, %q, %q", c.args, code, out, errOut)
		}
	}
}

// TestStatusTwoAnswers: a status call that answers twice ends with 1.
func TestStatusTwoAnswers(t *testing.T) {
	t.Parallel()
	st := hostcall.Status{Node: "a", NodeID: "b", Version: "v"}
	_, path := tokenMirror(t, map[string]hostapi.Call{hostcall.CallStatus: sendItems(st, st)})
	if code, _, errOut := cli("status", "--config", path); code != exitFail || !strings.Contains(errOut,
		"more than one status") {
		t.Errorf("status = %d, %q", code, errOut)
	}
}

// failWriter fails every write, as stdout does when its reader went away.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

// TestHostCommandsWriteFails: a command whose stdout fails ends with 1.
func TestHostCommandsWriteFails(t *testing.T) {
	t.Parallel()
	h := newHostTest(t)
	for _, args := range [][]string{{"session", "list"}, {"status", "--json"}, {"token", "list"}, {"config", "show"},
		{"token", "create", "--kind", "pull", "--name", "w1"}, {"token", "create", "--kind", "pull", "--name", "w2",
			"--json"}} {
		var stderr strings.Builder
		if code := run(append(args, "--config", h.path), failWriter{}, &stderr); code != exitFail {
			t.Errorf("%v = %d, %q", args, code, stderr.String())
		}
	}
	out, _ := h.run(exitOK, "session", "list", "--json")
	var s hostcall.SessionInfo
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	if code := run([]string{"session", "end", "--yes", "--json", s.Ref, "--config", h.path}, failWriter{},
		&stderr); code != exitFail {
		t.Errorf("session end --json = %d, %q", code, stderr.String())
	}
	// A switch with a value, and a flag with a value that is no switch.
	h.run(exitUsage, "audit", "export", "--json=maybe")
	h.run(exitUsage, "audit", "export", "--colour=red")
	h.run(exitUsage, "session", "end", "--nope", "0123456789abcdef")
	h.run(exitOK, "audit", "export", "--user=carol")
	if _, err := h.r.n.hostOps().EndSession(context.Background(), localCaller, "zz"); err == nil ||
		err.Code != hostcall.CodeInvalid {
		t.Errorf("end of a reference with the wrong form: %+v", err)
	}
	h.run(exitFail, "token", "revoke", "--yes", "a\x1bb")
}
