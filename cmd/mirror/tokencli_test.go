// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

func TestPrintCreated(t *testing.T) {
	until := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	tk := hostcall.TokenCreated{ID: "0a0a0a0a0a0a0a0a", Token: fakeToken("api"), Expires: until,
		RotatedFrom: "0b0b0b0b0b0b0b0b", OldWorksUntil: &until}
	var stdout, stderr bytes.Buffer
	if code := printCreated(tk, false, &stdout, &stderr); code != exitOK || stdout.String() != tk.Token+"\n" ||
		stderr.String() != "created 0a0a0a0a0a0a0a0a, expires 2026-12-21T12:00:00Z; 0b0b0b0b0b0b0b0b works until "+
			"2026-12-21T12:00:00Z\n" {
		t.Errorf("print = %d, %q, %q", code, &stdout, &stderr)
	}
	for _, v := range []string{"", "mirror_ssh_x", "mirror_pull_\x1b[2J", "mirror_api_A"} {
		stdout.Reset()
		tk.Token = v
		if code := printCreated(tk, false, &stdout, io.Discard); code != exitFail || stdout.Len() != 0 {
			t.Errorf("print of %q = %d, %q", v, code, &stdout)
		}
	}
}

func TestTokenRow(t *testing.T) {
	used := time.Date(2026, 12, 18, 11, 52, 0, 0, time.UTC)
	for _, c := range []struct {
		info hostcall.TokenInfo
		want string
	}{
		{hostcall.TokenInfo{ID: "1", Name: "ci", Kind: "pull", CreatedByName: "local:ops", Scopes: []string{"pull"},
			State: "active"}, "1 ci pull machine local:ops pull all 0001-01-01 0001-01-01 unknown active"},
		{hostcall.TokenInfo{ID: "2", Name: "box", Kind: "pull", Owner: &hostcall.UserRef{ID: 3, Name: "carol"},
			CreatedByName: "carol", Mirrors: []string{"a", "b"}, LastUsedAt: &used, State: "revoked"},
			"2 box pull carol carol - a,b 0001-01-01 0001-01-01 2026-12-18 11:52 revoked"},
		{hostcall.TokenInfo{ID: "3", Name: "siem", Kind: "api", CreatedByName: "local:a\tb\x1b",
			Scopes: []string{"audit.read"}}, "3 siem api machine local:a?b? audit.read - 0001-01-01 0001-01-01 " +
			"unknown -"},
	} {
		if got := strings.Join(tokenRow(c.info), " "); got != c.want {
			t.Errorf("row = %q, want %q", got, c.want)
		}
	}
}

func TestTokenHelp(t *testing.T) {
	for _, args := range [][]string{{"token", "create", "-h"}, {"token", "list", "-h"}, {"token", "revoke", "-h"},
		{"token", "rotate", "-h"}} {
		if code, _, errOut := cli(args...); code != exitOK || !strings.Contains(errOut, "-config") {
			t.Errorf("%v = %d, %q", args, code, errOut)
		}
	}
	if code, _, _ := cli("token", "list", "--json=maybe"); code != exitUsage {
		t.Errorf("a wrong flag value = %d", code)
	}
}

// oddCalls replace the token calls with answers that a mirror of this binary never sends.
func oddCalls() map[string]hostapi.Call {
	send := func(items ...any) hostapi.Call {
		return hostapi.Call{Run: func(_ context.Context, _ hostapi.Request, out *hostapi.Out) (int, *hostcall.Error) {
			for _, it := range items {
				if err := out.Item(it); err != nil {
					return 0, &hostcall.Error{Code: hostcall.CodeInternal, Message: err.Error()}
				}
			}
			return hostcall.ExitOK, nil
		}}
	}
	return map[string]hostapi.Call{
		hostcall.CallTokenRotate: send(),
		hostcall.CallTokenRevoke: send(hostcall.TokenRevoked{ID: "1"}, hostcall.TokenRevoked{ID: "2"}),
		hostcall.CallTokenList:   send(map[string]string{"id": "1", "value": "x"}),
		hostcall.CallTokenCreate: send(hostcall.TokenCreated{ID: "1", Token: "not a token"}),
	}
}

func TestTokenOddAnswers(t *testing.T) {
	_, path := tokenMirror(t, oddCalls())
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"rotate", "0123456789abcdef"}, "mirror sent no answer"},
		{[]string{"revoke", "--yes", "0123456789abcdef"}, "more than one answer"},
		{[]string{"list"}, "not valid"},
		{[]string{"create", "--kind", "pull", "--name", "x"}, "a token that is not valid"},
	} {
		code, out, errOut := cli(append(append([]string{"token"}, c.args...), "--config", path)...)
		if code != exitFail || strings.Contains(out, "not a token") || !strings.Contains(errOut, c.want) {
			t.Errorf("%v = %d, %q, %q", c.args, code, out, errOut)
		}
	}
}

// closedOps returns the token operations on a database that is closed, so every read and write fails.
func closedOps(t *testing.T) (tokenOps, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "db", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	m, err := auth.NewManager(st, auth.DefaultSettings(), service.AuthAudit(log))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	return tokenOps{accounts: m, st: st, log: slog.New(slog.NewTextHandler(&b, nil)), mirror: onlyNpm}, &b
}

func TestTokenOpsOnAClosedDatabase(t *testing.T) {
	ops, log := closedOps(t)
	ctx := context.Background()
	by := hostcall.Caller{Name: "ops", ID: "1000", IDKind: "uid", PID: 9}
	_, e1 := ops.CreateToken(ctx, by, hostcall.TokenCreateArgs{Kind: "pull", Name: "ci"})
	_, e2 := ops.RotateToken(ctx, by, "0123456789abcdef")
	_, e3 := ops.RevokeToken(ctx, by, "0123456789abcdef")
	_, e4 := ops.ListTokens(ctx, by)
	for i, e := range []*hostcall.Error{e1, e2, e3, e4} {
		if e == nil || e.Code != hostcall.CodeInternal || !strings.Contains(e.Message, "see the log of the server") {
			t.Errorf("call %d: %v", i, e)
		}
	}
	if strings.Count(log.String(), "category=local-socket") != 4 || strings.Contains(log.String(), "ci") {
		t.Errorf("log %q", log)
	}
	if _, e := ops.RotateToken(ctx, by, "x"); e == nil || e.Code != hostcall.CodeInvalid {
		t.Errorf("rotate a bad id: %v", e)
	}
}

func TestTokenInfoNames(t *testing.T) {
	names := map[int64]string{1: "carol"}
	for _, c := range []struct {
		owner     int64
		createdBy string
		owner2    string
		by        string
	}{
		{1, "user:1", "carol", "carol"},
		{5, "user:7", "user:5", "user:7"},
		{0, "user:x", "", "user:x"},
		{0, "local:ops", "", "local:ops"},
	} {
		info := tokenInfo(auth.ListedToken{OwnerID: c.owner, CreatedBy: c.createdBy}, names)
		owner := ""
		if info.Owner != nil {
			owner = info.Owner.Name
		}
		if owner != c.owner2 || info.CreatedByName != c.by || info.CreatedBy != c.createdBy {
			t.Errorf("tokenInfo(%d, %s) = owner %q, created by %q", c.owner, c.createdBy, owner, info.CreatedByName)
		}
	}
}
