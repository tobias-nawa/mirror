// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// hostTest is a running mirror with the user carol, her pull token, and a login session of hers; secrets are the
// token and the session, which no command may print.
type hostTest struct {
	t       *testing.T
	r       *running
	path    string
	tokenID string
	secrets []string
	// printed collects stdout and stderr of every command.
	printed strings.Builder
}

func newHostTest(t *testing.T) *hostTest {
	t.Helper()
	r, path := tokenMirror(t, nil)
	ctx := context.Background()
	id, err := r.n.accounts.CreateUser(ctx, operatorActor(), auth.NewUser{Name: "carol", Role: auth.Developer,
		Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	carol := auth.PersonActor(auth.Person{ID: id, Name: "carol", Role: auth.Developer}).From(auth.Origin{
		Port: auth.UserPort, Address: netip.MustParseAddr("192.0.2.7")})
	tk, err := r.n.accounts.CreateToken(ctx, carol, auth.TokenRequest{Kind: auth.PullToken, Name: "laptop",
		Port: auth.UserPort})
	if err != nil {
		t.Fatal(err)
	}
	_, session, err := r.n.accounts.Login(ctx, auth.Origin{Port: auth.UserPort,
		Address: netip.MustParseAddr("192.0.2.7")}, "carol", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	pull := tk.Secret.Reveal()
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), pull, http.StatusOK, "tgz demo 1.0.0")
	return &hostTest{t: t, r: r, path: path, tokenID: tk.ID, secrets: []string{secretOf(t, pull), session.Reveal()}}
}

// run runs mirror with args and the config file, checks the exit code, and returns stdout and stderr.
func (h *hostTest) run(code int, args ...string) (string, string) {
	h.t.Helper()
	got, out, errOut := cli(append(args, "--config", h.path)...)
	h.printed.WriteString(out + errOut)
	if got != code {
		h.t.Errorf("%v = %d, want %d; stdout %q, stderr %q", args, got, code, out, errOut)
	}
	return out, errOut
}

// checkNoSecret checks that no command and no line of the server log printed the token or the session.
func (h *hostTest) checkNoSecret() {
	h.t.Helper()
	for _, s := range h.secrets {
		if strings.Contains(h.printed.String(), s) || strings.Contains(h.r.stderr.String(), s) {
			h.t.Error("a command or the server log printed a token or a session")
		}
	}
}

func TestAuditExportCommand(t *testing.T) {
	t.Parallel()
	h := newHostTest(t)
	out, errOut := h.run(exitOK, "audit", "export", "--package", "demo", "--since", "1h")
	actor := "token:" + h.tokenID + " (laptop, carol)"
	if !strings.Contains(out, actor+"  package.") || !strings.Contains(out, "  npmjs  demo  1.0.0  ") ||
		!strings.HasSuffix(errOut, " entries\n") {
		t.Errorf("export:\n%s%s", out, errOut)
	}
	out, _ = h.run(exitOK, "audit", "export", "--user", "carol", "--kind", "pull", "--json")
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	for i, line := range lines {
		var l struct{ Record, Kind, Actor string }
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		last := i == len(lines)-1
		if last != (l.Record == "head") || !last && (l.Actor != "token:"+h.tokenID || !strings.HasPrefix(l.Kind,
			"package.")) {
			t.Errorf("line %d: %s", i, line)
		}
	}
	for _, args := range [][]string{{"--token", h.tokenID}, {"--kind", "change", "--until", "2026-01-01T00:00:00Z"},
		{"--mirror", "npmjs", "--version", "1.0.0", "--kind", "package.serve"}} {
		h.run(exitOK, append([]string{"audit", "export"}, args...)...)
	}
	h.checkNoSecret()
}

func TestAuditExportRefuses(t *testing.T) {
	t.Parallel()
	h := newHostTest(t)
	for _, c := range []struct {
		code int
		args []string
		want string
	}{
		{exitUsage, []string{"--since", "yesterday"}, "--since is RFC 3339"},
		{exitUsage, []string{"--until", "-3h"}, "--until is RFC 3339"},
		{exitUsage, []string{"demo"}, "takes no argument"},
		{exitUsage, []string{"--user", "carol", "--token", h.tokenID}, "not both"},
		{exitUsage, []string{"--color"}, "not defined"},
		{exitFail, []string{"--kind", "package.steal"}, "--kind: the value is pull, change"},
		{exitFail, []string{"--user", "nobody"}, "no user has this name"},
		{exitFail, []string{"--token", "laptop"}, "the token id is not valid"},
		{exitFail, []string{"--package", "a\x1bb"}, "control character"},
		{exitFail, []string{"--since", "2h", "--until", "3h"}, "--until must be after --since"},
		{exitFail, []string{"--version", "1.*"}, "a filter is not valid"},
	} {
		out, errOut := h.run(c.code, append([]string{"audit", "export"}, c.args...)...)
		if out != "" || !strings.Contains(errOut, c.want) || strings.Contains(errOut, "\x1b") {
			t.Errorf("%v: stdout %q, stderr %q; want %q", c.args, out, errOut, c.want)
		}
	}
	h.run(exitUsage, "audit", "import")
	for _, args := range [][]string{{"audit"}, {"session"}} {
		if code, out, errOut := cli(args...); code != exitUsage || out != "" || !strings.HasPrefix(errOut, "Usage:") {
			t.Errorf("%v = %d, %q", args, code, errOut)
		}
	}
	if out, _ := h.run(exitOK, "audit", "help"); !strings.Contains(out, "Usage: mirror audit export") {
		t.Errorf("help: %q", out)
	}
	h.r.stop()
	if _, errOut := h.run(hostcall.ExitNotRunning, "audit", "export"); !strings.Contains(errOut, "not running") {
		t.Errorf("while mirror is stopped: %q", errOut)
	}
	h.checkNoSecret()
}

func TestSessionCommands(t *testing.T) {
	h := newHostTest(t)
	out, _ := h.run(exitOK, "session", "list", "--json")
	var s hostcall.SessionInfo
	if err := json.Unmarshal([]byte(out), &s); err != nil || s.User.Name != "carol" || s.Port != "user" ||
		len(s.Ref) != 16 {
		t.Fatalf("list --json: %q, %v", out, err)
	}
	if out, _ := h.run(exitOK, "session", "list", "--user", "carol"); !strings.HasPrefix(out, "ref ") ||
		!strings.Contains(out, s.Ref+"  carol  user  ") {
		t.Errorf("list:\n%s", out)
	}
	h.run(exitFail, "session", "list", "--user", "nobody")
	h.run(exitUsage, "session", "list", "carol")

	answering(t, "n\n", true)
	if _, errOut := h.run(exitFail, "session", "end", s.Ref); !strings.Contains(errOut, "canceled") {
		t.Errorf("no: %q", errOut)
	}
	answering(t, "", false)
	if _, errOut := h.run(exitFail, "session", "end", s.Ref); !strings.Contains(errOut, "pass --yes") {
		t.Errorf("no terminal: %q", errOut)
	}
	answering(t, "y\n", true)
	if out, _ := h.run(exitOK, "session", "end", s.Ref); out != "ended "+s.Ref+"\n" {
		t.Errorf("end = %q", out)
	}
	if _, err := h.r.n.accounts.CheckSession(context.Background(), auth.Origin{Port: auth.UserPort,
		Address: netip.MustParseAddr("192.0.2.7")}, h.secrets[1]); err == nil {
		t.Error("the session works after it ended")
	}
	if out, _ := h.run(exitOK, "session", "list"); strings.Contains(out, s.Ref) {
		t.Errorf("the session is still listed:\n%s", out)
	}
	if _, errOut := h.run(exitFail, "session", "end", "--yes", "--json", s.Ref); !strings.Contains(errOut,
		"no session with reference "+s.Ref) {
		t.Errorf("end again: %q", errOut)
	}
	h.endWithJSON()
	entries := auditEntries(t, h.r, "session.end")
	if len(entries) != 2 || !strings.HasPrefix(entries[0].Actor, "local:") {
		t.Errorf("session.end entries: %+v", entries)
	}
	h.checkNoSecret()
}

// endWithJSON logs carol in again and ends that session with --yes and --json.
func (h *hostTest) endWithJSON() {
	h.t.Helper()
	_, again, err := h.r.n.accounts.Login(context.Background(), auth.Origin{Port: auth.UserPort,
		Address: netip.MustParseAddr("192.0.2.7")}, "carol", "correct horse battery staple")
	if err != nil {
		h.t.Fatal(err)
	}
	h.secrets = append(h.secrets, again.Reveal())
	out, _ := h.run(exitOK, "session", "list", "--json")
	var s hostcall.SessionInfo
	if err := json.Unmarshal([]byte(out), &s); err != nil || s.Port != "user" {
		h.t.Fatalf("list --json: %q, %v", out, err)
	}
	if out, _ := h.run(exitOK, "session", "end", "--yes", "--json", s.Ref); out != `{"ref":"`+s.Ref+`"}`+"\n" {
		h.t.Errorf("end --json = %q", out)
	}
}

func TestSessionCommandsRefuse(t *testing.T) {
	t.Parallel()
	h := newHostTest(t)
	for _, c := range []struct {
		code int
		args []string
		want string
	}{
		// "--" ends the flags: a secret that starts with "-" is an argument then (TestNoFlagEcho covers it without).
		{exitFail, []string{"end", "--yes", "--", h.secrets[1]}, "not valid"},
		{exitFail, []string{"end", "--yes", "0123456789abcdef"}, "no session with reference"},
		{exitFail, []string{"end", "--yes", "0123456789ABCDEF"}, "16 digits 0-9 and a-f"},
		{exitUsage, []string{"list", "--all"}, "not defined"},
		{exitUsage, []string{"end", "--yes"}, "give one session reference"},
		{exitUsage, []string{"end", "--yes", "a", "b"}, "give one session reference"},
		{exitUsage, []string{}, "Usage: mirror session"},
		{exitUsage, []string{"kill"}, "unknown command"},
	} {
		out, errOut := h.run(c.code, append([]string{"session"}, c.args...)...)
		if out != "" || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: stdout %q, stderr %q; want %q", c.args, out, errOut, c.want)
		}
	}
	if out, _ := h.run(exitOK, "session", "help"); !strings.Contains(out, "Usage: mirror session") {
		t.Errorf("help: %q", out)
	}
	h.checkNoSecret()
}

// TestHostOpsFail: a caller without an account runs nothing, and a closed database fails each call with internal
// and a log line that names the call and no value.
func TestHostOpsFail(t *testing.T) {
	t.Parallel()
	h := newHostTest(t)
	ops := h.r.n.hostOps()
	ctx := context.Background()
	stranger := hostcall.Caller{}
	noEmit := func(hostcall.AuditLine) error { return nil }
	if err := ops.ExportAudit(ctx, stranger, hostcall.AuditExportArgs{}, noEmit); err.Code != hostcall.CodeCallerUnknown {
		t.Errorf("export: %+v", err)
	}
	if _, err := ops.ListSessions(ctx, stranger, hostcall.SessionListArgs{}); err.Code != hostcall.CodeCallerUnknown {
		t.Errorf("list: %+v", err)
	}
	if _, err := ops.EndSession(ctx, stranger, "0123456789abcdef"); err.Code != hostcall.CodeCallerUnknown {
		t.Errorf("end: %+v", err)
	}
	if _, err := ops.ListSessions(ctx, localCaller, hostcall.SessionListArgs{User: "a\nb"}); err.Code !=
		hostcall.CodeInvalid {
		t.Errorf("list with a control character: %+v", err)
	}
	if err := h.r.n.st.Close(); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]*hostcall.Error{
		"export": ops.ExportAudit(ctx, localCaller, hostcall.AuditExportArgs{}, noEmit),
		"list":   second(ops.ListSessions(ctx, localCaller, hostcall.SessionListArgs{})),
		"list of a user": second(ops.ListSessions(ctx, localCaller,
			hostcall.SessionListArgs{User: "carol"})),
		"end": second(ops.EndSession(ctx, localCaller, "0123456789abcdef")),
	} {
		if err == nil || err.Code != hostcall.CodeInternal {
			t.Errorf("%s on a closed database: %+v", name, err)
		}
	}
	if log := h.r.stderr.String(); !strings.Contains(log, "call=session.list") || strings.Contains(log, "carol") {
		t.Errorf("server log:\n%s", log)
	}
}

// localCaller is an operator on the host with an account.
var localCaller = hostcall.Caller{Name: "ops", ID: "1000", IDKind: "uid", PID: 1}

func second[T any](_ T, err *hostcall.Error) *hostcall.Error { return err }

func TestAuditRows(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		line, name, owner, want string
		entry                   bool
	}{
		{`{"record":"head","node":"n"}`, "", "", "", false},
		{`{"record":"entry","time":"2026-12-01T10:00:00Z","kind":"package.serve","actor":"user:1",` +
			`"would_block":"cooldown-active","package":"a\u001bb"}`, "alice", "",
			"2026-12-01T10:00:00Z  user:1 (alice)  package.serve  -  a?b  -  would-block:cooldown-active", true},
	} {
		got, entry, err := auditRow(hostcall.AuditLine{Line: json.RawMessage(c.line), ActorName: c.name,
			ActorOwner: c.owner})
		if err != nil || got != c.want || entry != c.entry {
			t.Errorf("%s: %q, %v, %v", c.line, got, entry, err)
		}
	}
	if _, _, err := auditRow(hostcall.AuditLine{Line: json.RawMessage(`[1]`)}); err == nil {
		t.Error("a line that is no object passed")
	}
	var b strings.Builder
	if err := printJSONLine(&b, json.RawMessage(`"text"`)); err == nil {
		t.Error("a JSON line that is no object passed")
	}
	seen := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if row := sessionRow(hostcall.SessionInfo{Ref: "r", LastSeen: &seen}); row[1] != "-" || row[5] != "2026-12-01 10:00" {
		t.Errorf("session row %v", row)
	}
	for _, args := range [][]string{{"audit", "-h"}, {"session", "--help"}} {
		if code, out, _ := cli(args...); code != exitOK || !strings.HasPrefix(out, "Usage: mirror ") {
			t.Errorf("%v = %d, %q", args, code, out)
		}
	}
}

// FuzzAuditRow: a line from the server never puts a control character on the terminal, and a JSON line is printed
// as one line of valid JSON or not at all.
func FuzzAuditRow(f *testing.F) {
	f.Add([]byte(`{"record":"entry","actor":"token:0a","package":"a\u001bb","code":"ok"}`), "laptop\x9b")
	f.Add([]byte(`{"record":"head","node":"n","seq":1}`), "")
	f.Add([]byte("{\"record\":\"entry\"}\n{}"), "x")
	f.Fuzz(func(t *testing.T, line []byte, name string) {
		row, _, err := auditRow(hostcall.AuditLine{Line: line, ActorName: name, ActorOwner: name})
		if err == nil && strings.ContainsFunc(row, func(r rune) bool {
			return r < 0x20 || r == 0x7f ||
				(r >= 0x80 && r < 0xa0)
		}) {
			t.Errorf("row %q holds a control character", row)
		}
		var b strings.Builder
		if printJSONLine(&b, line) == nil {
			out := b.String()
			if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") || !json.Valid([]byte(out)) {
				t.Errorf("JSON line %q", out)
			}
		}
	})
}

// FuzzFlagTime: a time flag is a time or an error that leaves the value out.
func FuzzFlagTime(f *testing.F) {
	for _, s := range []string{"24h", "7d", "2026-12-01T00:00:00Z", "-3h", "0", "9999999999999d", "x"} {
		f.Add(s)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	_, refused := flagTime("--since", "x", now)
	f.Fuzz(func(t *testing.T, v string) {
		got, err := flagTime("--since", v, now)
		switch {
		case err != nil && (got != nil || err.Error() != refused.Error()):
			t.Errorf("%q: %v, %v", v, got, err)
		case err == nil && v != "" && got == nil:
			t.Errorf("%q: no time and no error", v)
		}
	})
}
