// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

// closer is a doer that counts the calls of CloseIdleConnections.
type closer struct {
	answer
	closed int
}

func (c *closer) CloseIdleConnections() { c.closed++ }

func TestUpstreamHealth(t *testing.T) {
	at := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	h := newUpstreamHealth(func() time.Time { return at })
	up := &closer{answer: answer{status: 200}}
	doers := h.wrap(map[string]service.Doer{"m": up})
	if again := h.wrap(map[string]service.Doer{"m": up}); again["m"] != doers["m"] {
		t.Error("a doer that a reload keeps got a new wrapper")
	}
	if _, sent := h.get("m"); sent {
		t.Fatal("a record before any fetch")
	}
	get := func() {
		req, _ := http.NewRequest(http.MethodGet, "https://up.example/", nil)
		_, _ = doers["m"].Do(req)
	}
	get()
	if f, _ := h.get("m"); !f.OK || !f.Last.Equal(at) {
		t.Fatalf("after a fetch: %+v", f)
	}
	up.status, at = 503, at.Add(time.Minute)
	get()
	up.err, up.status = errors.New("tls"), 0
	at = at.Add(time.Minute)
	get()
	if f, _ := h.get("m"); f.OK || !f.Since.Equal(at.Add(-time.Minute)) || !f.Last.Equal(at.Add(-2*time.Minute)) {
		t.Fatalf("down: %+v", f)
	}
	// A fetch that its client ended changes nothing.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://up.example/", nil)
	up.err = nil
	up.status = 200
	_, _ = doers["m"].Do(req)
	if f, _ := h.get("m"); f.OK {
		t.Errorf("a canceled fetch counted: %+v", f)
	}
	doers["m"].(interface{ CloseIdleConnections() }).CloseIdleConnections()
	(&healthDoer{d: &answer{}}).CloseIdleConnections()
	if up.closed != 1 {
		t.Errorf("closed %d", up.closed)
	}
	var none *upstreamHealth
	if got := none.wrap(map[string]service.Doer{"m": up}); got["m"] != service.Doer(up) {
		t.Error("a node without a record wraps")
	}
	if same(doerFunc(nil), doerFunc(nil)) {
		t.Error("functions compare")
	}
}

func TestTestAndRecord(t *testing.T) {
	n := &node{health: newUpstreamHealth(time.Now)}
	m := &config.Mirror{Type: "go", Upstream: "https://proxy.example/"}
	if err := n.testAndRecord(context.Background(), "g", &answer{status: 500}, m); err == nil {
		t.Fatal("a server error passed")
	}
	if _, sent := n.health.get("g"); sent {
		t.Error("a failed test request is recorded")
	}
	if err := n.testAndRecord(context.Background(), "g", &answer{status: 404, contentType: "text/plain"}, m); err != nil {
		t.Fatal(err)
	}
	if f, sent := n.health.get("g"); !sent || !f.OK {
		t.Errorf("a passed test request: %+v", f)
	}
}
