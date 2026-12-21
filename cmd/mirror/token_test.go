// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// tokenMirror starts mirror with its local socket in a folder that passes the checks, with extra calls, and returns
// it with the path of its config file.
func tokenMirror(t *testing.T, calls map[string]hostapi.Call) (*running, string) {
	t.Helper()
	dir := socketDir(t)
	path := testConfig(t, t.TempDir(), fmt.Sprintf("\n[host]\nsocket_dir = %q\n", filepath.ToSlash(dir)))
	r := startServe(t, path, newFakeRegistry(t), func(o *startOptions) {
		o.noLocal = false
		o.localCalls = calls
	})
	return r, path
}

// cli runs mirror with args and returns the exit code, stdout, and stderr.
func cli(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// auditLine is an entry of the export of the audit log.
type auditLine struct {
	Record  string `json:"record"`
	Kind    string `json:"kind"`
	Actor   string `json:"actor"`
	Port    string `json:"port"`
	Details struct {
		Notes []audit.Note `json:"notes"`
	} `json:"details"`
}

func (l auditLine) note(name string) string {
	for _, n := range l.Details.Notes {
		if n.Name == name {
			return n.Value
		}
	}
	return ""
}

// tokenEntries returns the entries of the token kinds in the audit log of r, and the whole export.
func tokenEntries(t *testing.T, r *running) ([]auditLine, string) {
	t.Helper()
	log, err := audit.New(context.Background(), r.n.st, r.n.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if _, err := log.Export(context.Background(), audit.Filter{}, &b); err != nil {
		t.Fatal(err)
	}
	var out []auditLine
	for line := range strings.Lines(b.String()) {
		var l auditLine
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatal(err)
		}
		if l.Record == "entry" && strings.HasPrefix(l.Kind, "token.") {
			out = append(out, l)
		}
	}
	return out, b.String()
}

// checkLocalActor checks that an entry names the account of this process as the operator on the host, with its
// id and process id first among the notes.
func checkLocalActor(t *testing.T, l auditLine) {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	notes := l.Details.Notes
	if l.Port != "local" || len(notes) < 2 || notes[0].Value != u.Uid || notes[1] != (audit.Note{Name: "pid",
		Value: strconv.Itoa(os.Getpid())}) || (notes[0].Name != "uid" && notes[0].Name != "sid") {
		t.Errorf("entry %s: port %s, notes %+v; want local with the account %s and pid %d", l.Kind, l.Port, notes,
			u.Uid, os.Getpid())
	}
	// On Windows the server names the account with LookupAccountSid, whose spelling of the domain can differ.
	if want := audit.Local(u.Username, u.Uid).String(); l.Actor != want &&
		(runtime.GOOS != "windows" || !strings.HasPrefix(l.Actor, "local:")) {
		t.Errorf("entry %s: actor %s, want %s", l.Kind, l.Actor, want)
	}
}

// secretOf returns the secret part of a token, the part that must never be shown again.
func secretOf(t *testing.T, token string) string {
	t.Helper()
	i := strings.LastIndexByte(token, '_')
	if !isTokenValue(token) || i < 0 || len(token)-i-1 != 64 {
		t.Fatalf("not a token: %q", token)
	}
	return token[i+1:]
}

// session runs the token commands against one mirror and keeps every token they printed and their stderr.
type session struct {
	t       *testing.T
	r       *running
	path    string
	secrets []string
	stderr  strings.Builder
}

// run runs `mirror token` with args and the config file, and fails the test on an exit code other than 0.
func (s *session) run(args ...string) (stdout, stderr string) {
	s.t.Helper()
	code, out, errOut := cli(append(append([]string{"token"}, args...), "--config", s.path)...)
	s.stderr.WriteString(errOut)
	if code != exitOK {
		s.t.Fatalf("token %v = %d, stdout %q, stderr %q", args, code, out, errOut)
	}
	return out, errOut
}

// issue runs a command that prints a new token and returns the token and its id.
func (s *session) issue(args ...string) (token, id string) {
	s.t.Helper()
	out, errOut := s.run(args...)
	token = strings.TrimSuffix(out, "\n")
	s.secrets = append(s.secrets, secretOf(s.t, token))
	id = strings.TrimSuffix(strings.Fields(errOut + " -")[1], ",")
	if !strings.HasPrefix(errOut, "created ") || !strings.Contains(token, "_"+id+"_") ||
		!strings.Contains(errOut, ", expires 20") || strings.Contains(out, " ") {
		s.t.Fatalf("token %v: stdout %q, stderr %q", args, out, errOut)
	}
	return token, id
}

func TestTokenCommands(t *testing.T) {
	t.Parallel()
	r, path := tokenMirror(t, nil)
	s := &session{t: t, r: r, path: path}
	pull, pullID := s.issue("create", "--kind", "pull", "--name", "ci", "--mirror", "npmjs")
	r.want(r.url("repository", "/npm/npmjs/demo"), pull, http.StatusOK, `"1.0.0"`)
	api := s.createJSON()

	_, nextID := s.issue("rotate", pullID)
	if !strings.Contains(s.stderr.String(), pullID+" works until") {
		t.Errorf("rotate does not say until when the old token works: %s", &s.stderr)
	}
	want := map[string]string{pullID: "rotated", api.ID: "active", nextID: "active"}
	checkStates(t, tokenListJSON(t, path), want)

	if out, _ := s.run("revoke", "--yes", nextID); out != "revoked "+nextID+"\n" {
		t.Errorf("revoke = %q", out)
	}
	if out, _ := s.run("revoke", "--yes", nextID); !strings.HasPrefix(out, "revoked "+nextID+" on 20") {
		t.Errorf("second revoke = %q", out)
	}
	// The revocation also ends the old token, which still worked in the overlap of its rotation.
	want[pullID], want[nextID] = "revoked", "revoked"
	checkStates(t, tokenListJSON(t, path), want)
	r.want(r.url("repository", "/npm/npmjs/demo"), pull, http.StatusUnauthorized, "")

	out, _ := s.run("list")
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "id ") || !strings.Contains(out, "machine") ||
		!strings.Contains(out, "audit.read,status.read") {
		t.Errorf("list:\n%s", out)
	}
	checkTokenAudit(t, r, pullID, nextID)
	s.checkNoSecret()
}

// createJSON creates an API token with --json and checks the fields of the object.
func (s *session) createJSON() hostcall.TokenCreated {
	s.t.Helper()
	out, _ := s.run("create", "--kind", "api", "--name", "siem", "--scope", "audit.read", "--scope", "status.read",
		"--expires", "30d", "--json")
	var api hostcall.TokenCreated
	if err := json.Unmarshal([]byte(out), &api); err != nil || api.Kind != "api" || api.Name != "siem" ||
		!slices.Equal(api.Scopes, []string{"audit.read", "status.read"}) {
		s.t.Fatalf("create --json: %q, %v", out, err)
	}
	for _, field := range []string{`"id":`, `"name":`, `"kind":`, `"scopes":`, `"expires":`, `"token":`} {
		if !strings.Contains(out, field) {
			s.t.Errorf("create --json lacks %s: %s", field, out)
		}
	}
	s.secrets = append(s.secrets, secretOf(s.t, api.Token))
	return api
}

// checkNoSecret checks that no token printed in the session is in the log of the server, the audit log, or stderr.
func (s *session) checkNoSecret() {
	s.t.Helper()
	_, export := tokenEntries(s.t, s.r)
	for where, text := range map[string]string{"server log": s.r.stderr.String(), "audit log": export,
		"stderr": s.stderr.String()} {
		for _, secret := range s.secrets {
			if strings.Contains(text, secret) {
				s.t.Errorf("the %s holds a token", where)
			}
		}
	}
	if log := s.r.stderr.String(); !strings.Contains(log, "call=token.create") || strings.Contains(log, "mirror_") {
		s.t.Errorf("server log:\n%s", log)
	}
}

// checkTokenAudit checks the entries of a session that created two tokens, rotated the first, revoked the successor,
// and revoked it once more.
func checkTokenAudit(t *testing.T, r *running, pullID, nextID string) {
	t.Helper()
	entries, _ := tokenEntries(t, r)
	kinds := make([]string, len(entries))
	for i, l := range entries {
		kinds[i] = l.Kind
		checkLocalActor(t, l)
	}
	// The second revoke changed nothing and wrote no entry.
	if !slices.Equal(kinds, []string{"token.create", "token.create", "token.rotate", "token.revoke",
		"token.revoke"}) {
		t.Fatalf("entries %v", kinds)
	}
	if e := entries[2]; e.note("id") != nextID || e.note("rotated_from") != pullID {
		t.Errorf("the rotation: %+v", e.Details.Notes)
	}
	if e := entries[4]; e.note("id") != pullID || e.note("revoked_with") != nextID {
		t.Errorf("the revocation in the overlap: %+v", e.Details.Notes)
	}
}

func tokenListJSON(t *testing.T, path string) []hostcall.TokenInfo {
	t.Helper()
	code, out, errOut := cli("token", "list", "--json", "--config", path)
	if code != exitOK {
		t.Fatalf("list --json = %d: %s", code, errOut)
	}
	var list []hostcall.TokenInfo
	for line := range strings.Lines(out) {
		var info hostcall.TokenInfo
		if err := json.Unmarshal([]byte(line), &info); err != nil {
			t.Fatalf("list --json line %q: %v", line, err)
		}
		list = append(list, info)
	}
	return list
}

func checkStates(t *testing.T, list []hostcall.TokenInfo, want map[string]string) {
	t.Helper()
	if len(list) != len(want) {
		t.Fatalf("list has %d tokens, want %d", len(list), len(want))
	}
	for _, info := range list {
		if info.State != want[info.ID] {
			t.Errorf("token %s %s: state %s, want %s", info.Name, info.ID, info.State, want[info.ID])
		}
	}
}
