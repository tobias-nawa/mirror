// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/server"
)

// holdCall is a call that keeps its connection, and so its place among the 16 calls, until release is closed.
func holdCall(entered chan<- struct{}, release <-chan struct{}) hostapi.Call {
	return hostapi.Call{Run: func(ctx context.Context, _ hostapi.Request, _ *hostapi.Out) (int, *hostcall.Error) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return hostcall.ExitOK, nil
	}}
}

func TestTokenCallsAtTheLimit(t *testing.T) {
	entered, release := make(chan struct{}, server.MaxLocalCalls), make(chan struct{})
	r, path := tokenMirror(t, map[string]hostapi.Call{"test.hold": holdCall(entered, release)})
	held := holdAll(t, path, entered)
	code, out, errOut := cli("token", "create", "--kind", "pull", "--name", "busy", "--config", path)
	if code != hostcall.ExitFail || out != "" || !strings.Contains(errOut, "mirror is busy, try again") {
		t.Errorf("a call over the limit = %d, %q, %q", code, out, errOut)
	}
	close(release)
	held.Wait()

	made := createAtOnce(t, path, 3*server.MaxLocalCalls)
	list := tokenListJSON(t, path)
	entries, _ := tokenEntries(t, r)
	if len(made) == 0 || len(list) != len(made) || len(entries) != len(made) {
		t.Errorf("%d tokens printed, %d listed, %d entries", len(made), len(list), len(entries))
	}
	for _, tok := range made {
		if strings.Contains(r.stderr.String(), secretOf(t, tok)) {
			t.Errorf("the server log holds a token")
		}
	}
}

// holdAll starts as many calls as the local socket serves at once, each of which keeps its place, and returns when
// all of them run.
func holdAll(t *testing.T, path string, entered <-chan struct{}) *sync.WaitGroup {
	t.Helper()
	c, code := hostClient(path, &strings.Builder{})
	if c == nil {
		t.Fatalf("client: %d", code)
	}
	var held sync.WaitGroup
	for range server.MaxLocalCalls {
		held.Go(func() {
			if _, err := c.Call(context.Background(), "test.hold", nil, false, func(json.RawMessage) error {
				return nil
			}); err != nil {
				t.Errorf("hold: %v", err)
			}
		})
	}
	for range server.MaxLocalCalls {
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatal("the calls that hold their place did not start")
		}
	}
	return &held
}

// createAtOnce runs n token commands at the same time and returns the tokens they printed. Each one creates its
// token with its entry, or gets busy and changes nothing.
func createAtOnce(t *testing.T, path string, n int) []string {
	t.Helper()
	tokens := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			code, out, errOut := cli("token", "create", "--kind", "pull", "--name", fmt.Sprintf("c%d", i),
				"--config", path)
			switch {
			case code == exitOK:
				tokens[i] = strings.TrimSuffix(out, "\n")
			case !strings.Contains(errOut, "mirror is busy"):
				t.Errorf("call %d = %d: %s", i, code, errOut)
			}
		})
	}
	wg.Wait()
	return slices.DeleteFunc(tokens, func(s string) bool { return s == "" })
}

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

// TestStdinTerminal runs revoke with stdin on the null device, a character device that is not a terminal, and on
// a pipe: neither is asked, both need --yes.
func TestStdinTerminal(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	saved := os.Stdin
	defer func() { os.Stdin = saved }()
	for _, f := range []*os.File{null, pr} {
		os.Stdin = f
		if in, terminal := stdinTerminal(); in != f || terminal {
			t.Errorf("%s: terminal %v", f.Name(), terminal)
		}
		code, _, errOut := cli("token", "revoke", "0123456789abcdef", "--config", "unused.toml")
		if code != exitFail || !strings.Contains(errOut, "no terminal to ask; pass --yes") ||
			strings.Contains(errOut, "Revoke token") {
			t.Errorf("%s: revoke = %d, %q", f.Name(), code, errOut)
		}
	}
}
