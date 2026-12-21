// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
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
	states, err := f.a.CheckStates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if states["integrity"].Severity != Critical || states["integrity"].Count != 2 ||
		states["feed"].Severity != Warning || states["access"].Severity != Info {
		t.Errorf("checks: %+v", states)
	}
	if _, ok := states["storage"]; ok {
		t.Errorf("a check without an alert: %+v", states["storage"])
	}
	// The newest raise of the most severe alerts of the check: hash-mismatch, not the later blob-damaged.
	if want := f.clock().Add(-time.Second); !states["integrity"].Since.Equal(want) {
		t.Errorf("since: %v, want %v", states["integrity"].Since, want)
	}
}

// TestCheckStates checks the state of a check as it changes: critical over warning, the count of every active
// alert past the bound of Active, an unknown kind in the cluster check, and the time a check went back to off.
func TestCheckStates(t *testing.T) {
	f := newFixture(t)
	f.raise(Event{Kind: "feed-record-unreadable", Subject: Subject{Type: "0"}})
	f.advance(time.Second)
	for i := range 3 {
		f.raise(Event{Kind: "feed-update-failed", Subject: Subject{Type: strconv.Itoa(i)}})
	}
	f.advance(time.Minute)
	f.clear("feed-update-failed", Subject{Type: "0"})
	cleared := f.clock().UTC()
	f.insertRow(store.Alert{Kind: "from-a-newer-node", Severity: "warning", Subject: []byte(`{}`)})
	states := f.states()
	// The newest raise of the warnings of the check: of feed-update-failed, not the older feed-record-unreadable.
	if st := states["feed"]; st.Count != 3 || st.Severity != Warning || !slices.Equal(st.Kinds,
		[]string{"feed-record-unreadable", "feed-update-failed"}) || !st.Since.Equal(cleared.Add(-time.Minute)) {
		t.Errorf("feed: %+v", st)
	}
	if states["cluster"].Severity != Warning {
		t.Errorf("an unknown kind has no check: %+v", states["cluster"])
	}
	f.clear("feed-record-unreadable", Subject{Type: "0"})
	for i := 1; i < 3; i++ {
		f.advance(time.Minute)
		f.clear("feed-update-failed", Subject{Type: strconv.Itoa(i)})
	}
	if st := f.states()["feed"]; st.Count != 0 || st.Severity != "" || !st.Since.Equal(f.clock().UTC()) ||
		st.Since.Equal(cleared) {
		t.Errorf("feed back to off: %+v, want since %v", st, f.clock())
	}
}

// clear clears the alert of kind and subject, or fails.
func (f *fixture) clear(kind string, subject Subject) {
	f.t.Helper()
	if err := f.a.Clear(context.Background(), kind, subject); err != nil {
		f.t.Fatal(err)
	}
}

// states returns the states of the checks, or fails.
func (f *fixture) states() map[string]CheckState {
	f.t.Helper()
	states, err := f.a.CheckStates(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	return states
}

// insertRow stores r as it is, as a newer node or a damaged database would leave it.
func (f *fixture) insertRow(r store.Alert) {
	f.t.Helper()
	r.ID, r.Scope, r.Node = newID(), string(ClusterScope), "node-1"
	r.SubjectKey = Subject{Mirror: r.ID}.key(r.Kind, "", false)
	r.RaisedAt, r.LastSeenAt = f.clock().UTC(), f.clock().UTC()
	err := f.st.WriteAudit(context.Background(), func(w *store.AuditWriter) error {
		return w.Alerts().Insert(context.Background(), r)
	})
	if err != nil {
		f.t.Fatal(err)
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

// TestDamagedRow checks that a stored subject that stored would not write shows empty and marked refused, once in
// the log, and does not hide the other alerts of Active, List, and Get.
func TestDamagedRow(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.raise(Event{Kind: "blob-damaged", Subject: pkg("m", "p", "1")})
	f.insertRow(store.Alert{Kind: "blob-damaged", Severity: "critical", Subject: []byte(`{"mirror":"a\u0007"}`)})
	f.insertRow(store.Alert{Kind: "from-a-newer-node", Severity: "info", Subject: []byte(`{}`)})
	all, _, err := f.a.Active(ctx, 10)
	if err != nil || len(all) != 3 {
		t.Fatalf("active: %d, %v", len(all), err)
	}
	listed, _, err := f.a.List(ctx, Filter{}, Cursor{}, 10)
	if err != nil || len(listed) != 3 {
		t.Fatalf("list: %d, %v", len(listed), err)
	}
	damaged := 0
	for _, v := range all {
		if v.Kind == "from-a-newer-node" && v.Message == "" {
			t.Errorf("unknown kind: %+v", v)
		}
		if v.Subject.Mirror == "" && len(v.Subject.Refused) == len(fieldNames()) {
			damaged++
			if got, err := f.a.Get(ctx, v.ID); err != nil || got.Subject.Mirror != "" {
				t.Errorf("get: %+v, %v", got, err)
			}
		}
	}
	if damaged != 1 {
		t.Errorf("damaged rows shown: %d", damaged)
	}
	if n := strings.Count(f.logs.String(), "cannot read"); n != 1 {
		t.Errorf("log lines of the damaged row: %d", n)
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

// TestDamagedRowFoldsAndEnds checks that an alert whose stored subject this version cannot read still takes a
// higher severity and ends: its entries then name every field refused.
func TestDamagedRowFoldsAndEnds(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	r := store.Alert{ID: newID(), Kind: "feed-update-failed", Severity: "warning", Scope: string(NodeScope),
		Node: "node-1", SubjectKey: Subject{Type: "go"}.key("feed-update-failed", "node-1", false),
		Subject: []byte(`{"type":"a\u0007"}`), RaisedAt: f.clock().UTC(), LastSeenAt: f.clock().UTC()}
	err := f.st.WriteAudit(ctx, func(w *store.AuditWriter) error { return w.Alerts().Insert(ctx, r) })
	if err != nil {
		t.Fatal(err)
	}
	f.raise(Event{Kind: "feed-update-failed", Subject: Subject{Type: "go"}, Severity: Critical})
	if v := f.only(); v.ID != r.ID || v.Count != 2 || v.Severity != Critical {
		t.Errorf("folded: %+v", v)
	}
	if err := f.a.Clear(ctx, "feed-update-failed", Subject{Type: "go"}); err != nil {
		t.Fatal(err)
	}
	if n := len(f.active()); n != 0 {
		t.Errorf("active after the clear: %d", n)
	}
	for _, e := range append(f.entries(audit.AlertRaise), f.entries(audit.AlertClear)...) {
		if !strings.Contains(string(e.Details), `\"refused\"`) {
			t.Errorf("entry %s: %s", e.Kind, e.Details)
		}
	}
}

// TestCounts: every kind of this version has a count, 0 without an active alert, sorted by name; a kind of another
// version has none and counts in the cluster check; each check with an active alert has its most severe one.
func TestCounts(t *testing.T) {
	f := newFixture(t)
	for i := range 2 {
		f.raise(Event{Kind: "feed-update-failed", Subject: Subject{Type: strconv.Itoa(i)}})
	}
	f.raise(Event{Kind: "feed-record-unreadable", Subject: Subject{Type: "0"}})
	f.insertRow(store.Alert{Kind: "from-a-newer-node", Severity: "critical", Subject: []byte(`{}`)})
	got, err := f.a.Counts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Kinds) != len(kinds) {
		t.Fatalf("%d counts, want %d", len(got.Kinds), len(kinds))
	}
	for i, c := range got.Kinds {
		if i > 0 && got.Kinds[i-1].Kind >= c.Kind {
			t.Errorf("order: %s before %s", got.Kinds[i-1].Kind, c.Kind)
		}
		want := map[string]int{"feed-update-failed": 2, "feed-record-unreadable": 1}[c.Kind]
		if c.Count != want || c.Severity != kinds[c.Kind].severity || c.Scope != kinds[c.Kind].scope {
			t.Errorf("%+v, want count %d", c, want)
		}
	}
	if len(got.Checks) != 2 || got.Checks["feed"] != Warning || got.Checks["cluster"] != Critical {
		t.Errorf("checks = %v", got.Checks)
	}
}
