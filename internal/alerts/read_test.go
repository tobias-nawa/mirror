// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/store"
)

// TestViewHasNoAcknowledgment checks that the view a token reads has no field for who acknowledged or the note
// (docs/concepts/12-alerts-and-metrics.md, "Who sees an acknowledgment").
func TestViewHasNoAcknowledgment(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.raise(Event{Kind: "hash-mismatch", Subject: pkg("m", "p", "1")})
	id := f.only().ID
	if _, err := f.a.Acknowledge(ctx, admin(t, 5), []string{id}, "secret-ish note text"); err != nil {
		t.Fatal(err)
	}
	v, err := f.a.Get(ctx, id)
	if err != nil || v.State != store.AlertAcknowledged || v.EndedAt.IsZero() {
		t.Fatalf("view: %+v, %v", v, err)
	}
	typ := reflect.TypeFor[View]()
	for i := range typ.NumField() {
		switch typ.Field(i).Name {
		case "AcknowledgedBy", "Note", "By":
			t.Errorf("View has the field %s", typ.Field(i).Name)
		}
	}
}

// TestListAndGet checks the list, newest first, with filters and pages, and Get of an unknown or malformed id.
func TestListAndGet(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for i := range 5 {
		f.raise(Event{Kind: "feed-update-failed", Subject: Subject{Type: []string{"go", "npm", "pypi", "cargo",
			"maven"}[i]}})
		f.advance(time.Minute)
	}
	f.raise(Event{Kind: "hash-mismatch", Subject: pkg("m", "p", "1")})
	page, more, err := f.a.List(ctx, Filter{Kind: "feed-update-failed"}, Cursor{}, 3)
	if err != nil || !more || len(page) != 3 || page[0].Subject.Type != "maven" {
		t.Fatalf("first page: %+v, %v, %v", page, more, err)
	}
	next, more, err := f.a.List(ctx, Filter{Kind: "feed-update-failed"}, CursorOf(page[2]), 3)
	if err != nil || more || len(next) != 2 || next[1].Subject.Type != "go" {
		t.Errorf("second page: %+v, %v, %v", next, more, err)
	}
	all, _, err := f.a.List(ctx, Filter{State: store.AlertActive, Since: start.Add(time.Minute),
		Until: start.Add(5 * time.Minute)}, Cursor{}, 100)
	if err != nil || len(all) != 4 {
		t.Errorf("time filter: %d, %v", len(all), err)
	}
	checkGet(t, f, page[0].ID)
}

// checkGet checks Get of a known id, an unknown one, and a malformed one.
func checkGet(t *testing.T, f *fixture, id string) {
	t.Helper()
	ctx := context.Background()
	if v, err := f.a.Get(ctx, id); err != nil || v.ID != id {
		t.Errorf("get %q: %+v, %v", id, v, err)
	}
	for _, id := range []string{"x", "000000000000000000000000"} {
		if _, err := f.a.Get(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("get %q: %v", id, err)
		}
	}
	if ValidID("x") || !ValidID(id) {
		t.Error("ValidID")
	}
}

// TestActiveOrder checks the order of the status: the most severe first, then the oldest, with the bound, and the
// state of each check.
func TestActiveOrder(t *testing.T) {
	f := newFixture(t)
	f.raise(Event{Kind: "default-opened", Subject: Subject{Setting: "a"}})
	f.advance(time.Second)
	f.raise(Event{Kind: "feed-update-failed", Subject: Subject{Type: "go"}})
	f.advance(time.Second)
	f.raise(Event{Kind: "hash-mismatch", Subject: pkg("m", "p", "1")})
	f.advance(time.Second)
	f.raise(Event{Kind: "blob-damaged", Subject: pkg("m", "p", "1")})
	v, truncated, err := f.a.Active(context.Background(), 3)
	if err != nil || !truncated || len(v) != 3 {
		t.Fatalf("active: %d, %v, %v", len(v), truncated, err)
	}
	if v[0].Kind != "hash-mismatch" || v[1].Kind != "feed-update-failed" || v[2].Kind != "blob-damaged" {
		t.Errorf("order: %s %s %s", v[0].Kind, v[1].Kind, v[2].Kind)
	}
	all := f.active()
	states := CheckStates(all)
	if states["integrity"] != Critical || states["feed"] != Warning || states["access"] != Info ||
		states["storage"] != "" {
		t.Errorf("checks: %v", states)
	}
	if CheckStates([]View{{Kind: "from-a-newer-node", Severity: Warning}})["cluster"] != Warning {
		t.Error("an unknown kind has no check")
	}
}

// TestSweepKeepsEnded checks alerts.keep_ended: an ended alert stays for the time and is then deleted with its
// links, an active one stays, and the audit log entries stay.
func TestSweepKeepsEnded(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	keep := 30 * 24 * time.Hour
	f.a.keep = func() time.Duration { return keep }
	f.raise(Event{Kind: "feed-update-failed", Subject: Subject{Type: "go"},
		Entry: f.event(audit.FeedUpdate, audit.System)})
	ended := f.only().ID
	if err := f.a.Clear(ctx, "feed-update-failed", Subject{Type: "go"}); err != nil {
		t.Fatal(err)
	}
	f.raise(Event{Kind: "hash-mismatch", Subject: pkg("m", "p", "1")})
	f.advance(keep)
	if n, err := f.a.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("sweep at the limit: %d, %v", n, err)
	}
	f.advance(time.Second)
	if n, err := f.a.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("sweep past the limit: %d, %v", n, err)
	}
	if _, err := f.a.Get(ctx, ended); !errors.Is(err, ErrNotFound) {
		t.Errorf("the ended alert is still there: %v", err)
	}
	if links, err := f.st.AlertEvents(ctx, ended); err != nil || len(links) != 0 {
		t.Errorf("links: %v, %v", links, err)
	}
	if f.only().Kind != "hash-mismatch" || len(f.entries(audit.AlertClear)) != 1 {
		t.Error("the sweep touched an active alert or an audit log entry")
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.a.Run(runCtx, time.Hour, func(err error) { t.Error(err) })
	}()
	cancel()
	<-done
}

// TestDamagedRow checks that a stored subject that stored would not write is refused, not shown.
func TestDamagedRow(t *testing.T) {
	if _, err := view(store.Alert{Subject: []byte(`{"mirror":"a\u0007"}`)}); err == nil {
		t.Error("a control character was shown")
	}
	v, err := view(store.Alert{Kind: "from-a-newer-node", Subject: []byte(`{}`)})
	if err != nil || v.Message == "" {
		t.Errorf("unknown kind: %+v, %v", v, err)
	}
}

// TestEndedContext checks that every operation returns the error of a database call that fails, here because the
// context ended, and changes nothing.
func TestEndedContext(t *testing.T) {
	f := newFixture(t)
	f.raise(Event{Kind: "blob-damaged", Subject: pkg("m", "p", "1")})
	id := f.only().ID
	f.raise(Event{Kind: "default-opened", Subject: Subject{Setting: "user.tls", Port: "user"}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	op, err := Operator("ops", "1000", []audit.Note{{Name: "uid", Value: "1000"}, {Name: "pid", Value: "1"}})
	if err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"Get":          func() error { _, err := f.a.Get(ctx, id); return err },
		"List":         func() error { _, _, err := f.a.List(ctx, Filter{}, Cursor{}, 10); return err },
		"Active":       func() error { _, _, err := f.a.Active(ctx, 10); return err },
		"ClearExcept":  func() error { return f.a.ClearExcept(ctx, "default-opened", nil) },
		"Acknowledge":  func() error { _, err := f.a.Acknowledge(ctx, op, []string{id}, "checked"); return err },
		"Sweep":        func() error { _, err := f.a.Sweep(ctx); return err },
		"Clear":        func() error { return f.a.Clear(ctx, "default-opened", Subject{Setting: "user.tls"}) },
		"unknown kind": func() error { return f.a.Raise(context.Background(), Event{Kind: "no-such-kind"}) },
	} {
		if call() == nil {
			t.Errorf("%s: no error", name)
		}
	}
	f.a.mu.Lock()
	f.a.pending = nil
	f.a.mu.Unlock()
	err = f.st.WriteAudit(context.Background(), func(w *store.AuditWriter) error {
		if _, err := f.a.RaiseIn(context.Background(), w, Event{Kind: "no-such-kind"}); err == nil {
			t.Error("RaiseIn of an unknown kind")
		}
		if _, err := f.a.ClearIn(context.Background(), w, "no-such-kind", Subject{}); err == nil {
			t.Error("ClearIn of an unknown kind")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(f.active()); n != 2 {
		t.Errorf("%d active alerts, want the 2 of the start", n)
	}
}

// TestClearExceptKeepsNodeAlerts checks that ClearExcept keeps the node alert of a subject in keep and clears the
// one that is not.
func TestClearExceptKeepsNodeAlerts(t *testing.T) {
	f := newFixture(t)
	keep := Subject{Setting: "user.tls", Port: "user"}
	f.raise(Event{Kind: "default-opened", Subject: keep})
	f.raise(Event{Kind: "default-opened", Subject: Subject{Setting: "admin.tls", Port: "admin"}})
	if err := f.a.ClearExcept(context.Background(), "default-opened", []Subject{keep}); err != nil {
		t.Fatal(err)
	}
	if v := f.only(); v.Subject.Port != "user" || v.Scope != NodeScope {
		t.Errorf("kept %+v", v)
	}
}

// TestRunReportsFailures checks that Run calls failed for a sweep that fails while its context runs.
func TestRunReportsFailures(t *testing.T) {
	f := newFixture(t)
	// The database takes no time past the year 9999, so the deletion of the sweep fails.
	f.a.now = func() time.Time { return time.Date(10001, 1, 1, 0, 0, 0, 0, time.UTC) }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.a.Run(ctx, time.Hour, func(err error) { cancel() })
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("Run did not report the failed sweep")
	}
}

// TestRunSweepsEachInterval checks that Run sweeps again after each interval: an alert that ended long ago is gone
// after the second sweep.
func TestRunSweepsEachInterval(t *testing.T) {
	f := newFixture(t)
	f.raise(Event{Kind: "feed-update-failed", Subject: Subject{Type: "npm"}})
	if err := f.a.Clear(context.Background(), "feed-update-failed", Subject{Type: "npm"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.a.Run(ctx, time.Millisecond, func(error) {})
	}()
	time.Sleep(20 * time.Millisecond)
	f.advance(DefaultKeepEnded + time.Hour)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if all, _, err := f.a.List(context.Background(), Filter{}, Cursor{}, 10); err == nil && len(all) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run did not sweep the ended alert")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}
