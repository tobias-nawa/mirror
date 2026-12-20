// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// answering makes text the answer of the operator, from a terminal or from a pipe, for the rest of the test.
func answering(t *testing.T, text string, terminal bool) {
	t.Helper()
	answerIn = func() (io.Reader, bool) { return strings.NewReader(text), terminal }
	t.Cleanup(func() { answerIn = stdinTerminal })
}

// revokeCase is one run of mirror token revoke without --yes.
type revokeCase struct {
	name     string
	answer   string
	terminal bool
	code     int
	stderr   []string
}

func TestTokenRevokeAsks(t *testing.T) {
	r, path := tokenMirror(t, nil)
	s := &session{t: t, r: r, path: path}
	_, id := s.issue("create", "--kind", "pull", "--name", "ci")
	question := "Revoke token " + id + "? Builds that use it stop. [y/N] "
	for _, c := range []revokeCase{
		{"no terminal", "y\n", false, exitFail, []string{"pass --yes"}},
		{"no", "n\n", true, exitFail, []string{question, "canceled", "--yes"}},
		{"yes in words", "yes\n", true, exitFail, []string{question, "canceled"}},
		{"no answer", "", true, exitFail, []string{question, "canceled"}},
		{"y", " Y\n", true, exitOK, []string{question}},
	} {
		answering(t, c.answer, c.terminal)
		code, out, errOut := cli("token", "revoke", id, "--config", path)
		for _, want := range c.stderr {
			if !strings.Contains(errOut, want) {
				t.Errorf("%s: stderr %q, want %q", c.name, errOut, want)
			}
		}
		state := "active"
		if code == exitOK {
			state = "revoked"
			if out != "revoked "+id+"\n" {
				t.Errorf("%s: stdout %q", c.name, out)
			}
		}
		if code != c.code {
			t.Errorf("%s: exit code %d, want %d", c.name, code, c.code)
		}
		checkStates(t, tokenListJSON(t, path), map[string]string{id: state})
	}
}

func TestTokenRevokeOfAPastedToken(t *testing.T) {
	_, path := tokenMirror(t, nil)
	tok := fakeToken("pull")
	answering(t, "y\n", true)
	code, out, errOut := cli("token", "revoke", tok, "--config", path)
	if code != exitFail || out != "" || strings.Contains(errOut, "Revoke token") ||
		strings.Contains(errOut, tok[len(tok)-64:]) {
		t.Errorf("revoke of a token value = %d, %q, %q", code, out, errOut)
	}
}

// TestTokenRevokeNeedsTheConfirmation sends token.revoke over the socket without "confirmed": true, as a client
// other than the command could: the server refuses it and the token stays active.
func TestTokenRevokeNeedsTheConfirmation(t *testing.T) {
	r, path := tokenMirror(t, nil)
	s := &session{t: t, r: r, path: path}
	_, id := s.issue("create", "--kind", "pull", "--name", "ci")
	c, code := hostClient(path, io.Discard)
	if c == nil {
		t.Fatalf("client: exit code %d", code)
	}
	items := 0
	exit, err := c.Call(context.Background(), hostcall.CallTokenRevoke, hostcall.TokenIDArgs{ID: id}, false,
		func(json.RawMessage) error { items++; return nil })
	var e *hostcall.Error
	if !errors.As(err, &e) || e.Code != hostcall.CodeBadRequest || !strings.Contains(e.Message, "--yes") ||
		items != 0 || hostcall.Exit(err) != exitFail {
		t.Errorf("unconfirmed revoke = %d, %v, %d items", exit, err, items)
	}
	checkStates(t, tokenListJSON(t, path), map[string]string{id: "active"})
	if entries, _ := tokenEntries(t, r); len(entries) != 1 || entries[0].Kind != "token.create" {
		t.Errorf("audit entries after the refusal: %+v", entries)
	}
}

func TestStdinTerminal(t *testing.T) {
	if in, _ := stdinTerminal(); in != os.Stdin {
		t.Errorf("the answer comes from %v, want stdin", in)
	}
}
