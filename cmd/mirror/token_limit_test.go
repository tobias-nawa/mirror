// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"fmt"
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
	t.Parallel()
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
