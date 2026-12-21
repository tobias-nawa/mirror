// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/store"
)

// failOnce returns a context that has ended, so the next write fails as when the database does not answer.
func failOnce() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// TestQueueKeepsOrder checks that a clear after a raise held in memory waits behind it: the alert ends cleared, not
// raised, and keeps the time of its event, not the time it was written.
func TestQueueKeepsOrder(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	raisedAt := f.clock().UTC()
	if err := f.a.Raise(failOnce(), Event{Kind: "local-socket-unavailable"}); err == nil {
		t.Fatal("a raise with an ended context was written")
	}
	f.advance(time.Hour)
	if err := f.a.Clear(ctx, "local-socket-unavailable", Subject{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(f.active()); n != 0 {
		t.Fatalf("active after a raise and a clear: %d", n)
	}
	all, _, err := f.a.List(ctx, Filter{}, Cursor{}, 10)
	if err != nil || len(all) != 1 {
		t.Fatalf("list: %d, %v", len(all), err)
	}
	if v := all[0]; v.State != store.AlertCleared || !v.RaisedAt.Equal(raisedAt) ||
		!v.EndedAt.Equal(raisedAt.Add(time.Hour)) {
		t.Errorf("alert: %+v, want raised at %v", v, raisedAt)
	}
}

// TestQueueWaitsBehind checks that a raise behind one that still fails waits in memory, in order.
func TestQueueWaitsBehind(t *testing.T) {
	f := newFixture(t)
	f.a.pending = append(f.a.pending, pendingWrite{kind: "blob-damaged", run: func(context.Context) (Change,
		error) {
		return Change{}, errors.New("the database does not answer")
	}})
	if err := f.a.Raise(context.Background(), Event{Kind: "local-socket-unavailable"}); err == nil {
		t.Error("a raise behind a failing one was written")
	}
	if len(f.a.pending) != 2 || len(f.active()) != 0 || !strings.Contains(f.logs.String(), "waits in memory") {
		t.Errorf("held: %d, log: %s", len(f.a.pending), f.logs)
	}
}

// TestQueueDropsRefused checks that a write held in memory that the table refuses is dropped with a log line, and
// the ones behind it are written.
func TestQueueDropsRefused(t *testing.T) {
	f := newFixture(t)
	f.a.pending = append(f.a.pending, pendingWrite{kind: "blob-damaged", run: func(ctx context.Context) (Change,
		error) {
		err := f.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
			return w.Alerts().Insert(ctx, store.Alert{ID: newID(), Kind: "blob-damaged", Severity: "none"})
		})
		return Change{}, err
	}})
	f.raise(Event{Kind: "local-socket-unavailable"})
	if v := f.only(); v.Kind != "local-socket-unavailable" || len(f.a.pending) != 0 {
		t.Errorf("written: %+v, held: %d", v, len(f.a.pending))
	}
	if !strings.Contains(f.logs.String(), "refused by its rules") {
		t.Errorf("log: %s", f.logs)
	}
}

// TestRefusedIsNotHeld checks that a raise that can never succeed is not held in memory: a cause that is a token.
func TestRefusedIsNotHeld(t *testing.T) {
	f := newFixture(t)
	err := f.a.Raise(context.Background(), Event{Kind: "own-approval", Subject: pkg("m", "p", "1"),
		Cause: audit.Token("t1")})
	if !errors.Is(err, errRefused) || len(f.a.pending) != 0 || len(f.active()) != 0 {
		t.Errorf("raise: %v, held %d", err, len(f.a.pending))
	}
	if !strings.Contains(f.logs.String(), "refused by its rules") {
		t.Errorf("log: %s", f.logs)
	}
}

// TestOlderEvent checks that an event older than the last one of its alert, as from memory, still folds and clears.
func TestOlderEvent(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.raise(Event{Kind: "feed-update-failed", Subject: Subject{Type: "go"}})
	old := f.clock().Add(-time.Hour)
	err := f.st.WriteAgreed(ctx, func(ag *store.Agreed) error {
		if _, err := f.a.RaiseIn(ctx, ag.AuditLog(), Event{Kind: "feed-update-failed", Subject: Subject{Type: "go"},
			At: old}); err != nil {
			return err
		}
		_, err := f.a.clearAt(ctx, ag.AuditLog(), "feed-update-failed", Subject{Type: "go"}, old)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	all, _, err := f.a.List(ctx, Filter{}, Cursor{}, 10)
	if err != nil || len(all) != 1 || all[0].Count != 2 || !all[0].EndedAt.Equal(f.clock().UTC()) {
		t.Errorf("alert: %+v, %v", all, err)
	}
}

// TestKeepEndedHasAFloor checks that a keep_ended below 30 days keeps an ended alert for 30 days.
func TestKeepEndedHasAFloor(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.a.keep = func() time.Duration { return time.Hour }
	f.raise(Event{Kind: "local-socket-unavailable"})
	if err := f.a.Clear(ctx, "local-socket-unavailable", Subject{}); err != nil {
		t.Fatal(err)
	}
	f.advance(MinKeepEnded - time.Second)
	if n, err := f.a.Sweep(ctx); err != nil || n != 0 {
		t.Errorf("sweep before 30 days: %d, %v", n, err)
	}
	f.advance(2 * time.Second)
	if n, err := f.a.Sweep(ctx); err != nil || n != 1 {
		t.Errorf("sweep after 30 days: %d, %v", n, err)
	}
}

// TestLoginFoldsOffTheAdminPort checks that tries of a break-glass login on another port fold into one alert of the
// port, while each login on the admin port stays an alert of its own.
func TestLoginFoldsOffTheAdminPort(t *testing.T) {
	f := newFixture(t)
	for range 3 {
		f.raise(Event{Kind: "break-glass-login", Subject: Subject{Port: "user"}})
		f.raise(Event{Kind: "break-glass-login", Subject: Subject{Port: "repository"}})
		f.raise(Event{Kind: "break-glass-login", Subject: Subject{Port: "admin"}})
	}
	ports := map[string][]int64{}
	for _, v := range f.active() {
		ports[v.Subject.Port] = append(ports[v.Subject.Port], v.Count)
	}
	if len(ports["user"]) != 1 || ports["user"][0] != 3 || len(ports["repository"]) != 1 || len(ports["admin"]) != 3 {
		t.Errorf("alerts by port: %v", ports)
	}
}
