// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/store"
)

// TestRaiseAndFold checks that a second event with the same key folds into the active alert: the count and the
// last-seen time grow, the first event names the alert's audit entry, and only the raise writes alert.raise and a
// log line.
func TestRaiseAndFold(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	first := f.event(audit.PackageBlock, audit.Token("ci"))
	f.raise(Event{Kind: "hash-mismatch", Subject: pkg("npm-main", "lodash", "4.18.1"), Entry: first})
	f.advance(time.Minute)
	f.raise(Event{Kind: "hash-mismatch", Subject: pkg("npm-main", "lodash", "4.18.1"),
		Entry: f.event(audit.PackageBlock, audit.Token("ci"))})
	v := f.only()
	if v.Count != 2 || !v.LastSeenAt.Equal(start.Add(time.Minute)) || !v.RaisedAt.Equal(start) {
		t.Errorf("folded alert: %+v", v)
	}
	if v.EntryNode != first.Node || v.EntrySeq != first.Seq || !v.NeedsAck || v.Severity != Critical ||
		v.Scope != ClusterScope || v.Subject.Package != "lodash" {
		t.Errorf("alert fields: %+v", v)
	}
	if n := len(f.entries(audit.AlertRaise)); n != 1 {
		t.Errorf("alert.raise entries: %d, want 1", n)
	}
	if n := strings.Count(f.logs.String(), "alert=hash-mismatch"); n != 1 {
		t.Errorf("log lines: %d, want 1\n%s", n, f.logs)
	}
	links, err := f.st.AlertEvents(context.Background(), v.ID)
	if err != nil || len(links) != 2 {
		t.Errorf("links: %v, %v", links, err)
	}
	// Another version is another key.
	f.raise(Event{Kind: "hash-mismatch", Subject: pkg("npm-main", "lodash", "4.18.2")})
	if n := len(f.active()); n != 2 {
		t.Errorf("active alerts: %d, want 2", n)
	}
}

// TestLinksStopAt100 checks that an alert links the entries of its first 100 events, while the count goes on.
func TestLinksStopAt100(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for range store.MaxAlertEvents + 5 {
		f.raise(Event{Kind: "blob-damaged", Subject: pkg("npm-main", "a", "1.0.0"),
			Entry: f.event(audit.PackageServe, audit.System)})
	}
	v := f.only()
	links, err := f.st.AlertEvents(context.Background(), v.ID)
	if err != nil || len(links) != store.MaxAlertEvents || v.Count != store.MaxAlertEvents+5 {
		t.Errorf("links %d, count %d, error %v", len(links), v.Count, err)
	}
}

// TestCapAndSummary checks the cap of 100 active alerts of one kind per mirror: the further events fold into one
// summary alert that names the mirror only, another mirror has its own cap, and a kind that folds nothing has none.
func TestCapAndSummary(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for i := range MaxActive + 3 {
		f.raise(Event{Kind: "own-approval", Subject: pkg("npm-main", "p"+strconv.Itoa(i), "1.0.0")})
	}
	f.raise(Event{Kind: "own-approval", Subject: pkg("npm-other", "p", "1.0.0")})
	var summary []View
	for _, v := range f.active() {
		if v.Subject.Package == "" {
			summary = append(summary, v)
		}
	}
	if len(summary) != 1 || summary[0].Count != 3 || !reflect.DeepEqual(summary[0].Subject, Subject{Mirror: "npm-main"}) {
		t.Fatalf("summary: %+v", summary)
	}
	if n := len(f.active()); n != MaxActive+2 {
		t.Errorf("active alerts: %d, want %d", n, MaxActive+2)
	}
	// Each break-glass login is an alert of its own, past every cap.
	for range MaxActive + 2 {
		f.raise(Event{Kind: "break-glass-login", Subject: Subject{Port: "admin"}})
	}
	var logins int
	for _, v := range f.active() {
		if v.Kind == "break-glass-login" {
			logins++
			if v.Count != 1 {
				t.Errorf("a break-glass login folded: %+v", v)
			}
		}
	}
	if logins != MaxActive+2 {
		t.Errorf("break-glass alerts: %d, want %d", logins, MaxActive+2)
	}
	if strings.Contains(f.logs.String(), "alert=break-glass-login") {
		t.Error("the raise of a break-glass login logged a line; the login logs it within its own limit")
	}
}

// TestSummaryOfClearedKind checks that a summary of a measured kind ends with a clear of a key it counted, once no
// other alert of its kind and mirror is active.
func TestSummaryOfClearedKind(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	setting := func(i int) Subject { return Subject{Setting: "s" + strconv.Itoa(i)} }
	for i := range MaxActive + 1 {
		f.raise(Event{Kind: "default-opened", Subject: setting(i)})
	}
	for i := range MaxActive {
		if err := f.a.Clear(ctx, "default-opened", setting(i)); err != nil {
			t.Fatal(err)
		}
	}
	if v := f.only(); !reflect.DeepEqual(v.Subject, Subject{}) {
		t.Fatalf("left: %+v", v)
	}
	if err := f.a.Clear(ctx, "default-opened", setting(MaxActive)); err != nil {
		t.Fatal(err)
	}
	if n := len(f.active()); n != 0 {
		t.Errorf("active alerts after the clear of the counted key: %d", n)
	}
}

// TestSeverityGoesUp checks that an alert keeps its id when its severity rises, writes alert.raise again, and never
// goes down.
func TestSeverityGoesUp(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	s := Subject{Setting: "policy.dry_run"}
	f.raise(Event{Kind: "default-opened", Subject: s})
	id := f.only().ID
	f.raise(Event{Kind: "default-opened", Subject: s, Severity: Warning})
	f.raise(Event{Kind: "default-opened", Subject: s, Severity: Info})
	v := f.only()
	if v.ID != id || v.Severity != Warning || v.Count != 3 {
		t.Errorf("after the change of severity: %+v", v)
	}
	if n := len(f.entries(audit.AlertRaise)); n != 2 {
		t.Errorf("alert.raise entries: %d, want 2", n)
	}
	if err := f.a.Raise(context.Background(), Event{Kind: "default-opened", Subject: s, Severity: "loud"}); err == nil {
		t.Error("an unknown severity was raised")
	}
}

// TestClear checks the clear of a measured alert: alert.clear in the audit log, the next event raises a new alert,
// and a kind that ends with an acknowledgment is never cleared.
func TestClear(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := context.Background()
	s := Subject{Type: "go"}
	f.raise(Event{Kind: "feed-update-failed", Subject: s})
	first := f.only().ID
	if err := f.a.Clear(ctx, "feed-update-failed", s); err != nil {
		t.Fatal(err)
	}
	if n := len(f.active()); n != 0 || len(f.entries(audit.AlertClear)) != 1 {
		t.Fatalf("after the clear: %d active, %d entries", n, len(f.entries(audit.AlertClear)))
	}
	got, err := f.a.Get(ctx, first)
	if err != nil || got.State != store.AlertCleared || !got.EndedAt.Equal(start) {
		t.Errorf("cleared alert: %+v, %v", got, err)
	}
	// A clear without an active alert changes nothing.
	if err := f.a.Clear(ctx, "feed-update-failed", s); err != nil || len(f.entries(audit.AlertClear)) != 1 {
		t.Errorf("second clear: %v", err)
	}
	f.raise(Event{Kind: "feed-update-failed", Subject: s})
	if f.only().ID == first {
		t.Error("an event after the end folded into the ended alert")
	}
	f.raise(Event{Kind: "hash-mismatch", Subject: pkg("m", "p", "1")})
	if err := f.a.Clear(ctx, "hash-mismatch", pkg("m", "p", "1")); err == nil {
		t.Error("an alert of an event was cleared")
	}
	for _, kind := range []string{"made-up"} {
		if f.a.Clear(ctx, kind, s) == nil || f.a.Raise(ctx, Event{Kind: kind}) == nil ||
			f.a.ClearExcept(ctx, kind, nil) == nil {
			t.Errorf("kind %s was accepted", kind)
		}
	}
}

// TestClearExcept checks that the clear of the settings no longer in force keeps the ones that are.
func TestClearExcept(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	keep := Subject{Setting: "policy.dry_run"}
	f.raise(Event{Kind: "default-opened", Subject: keep})
	f.raise(Event{Kind: "default-opened", Subject: Subject{Setting: "policy.approve_own_request"}})
	f.raise(Event{Kind: "default-opened", Subject: Subject{Setting: "user.tls", Port: "user"}})
	if err := f.a.ClearExcept(context.Background(), "default-opened", []Subject{keep}); err != nil {
		t.Fatal(err)
	}
	if v := f.only(); v.Subject.Setting != "policy.dry_run" {
		t.Errorf("kept: %+v", v)
	}
	if err := f.a.ClearExcept(context.Background(), "own-approval", nil); err == nil {
		t.Error("an alert of an event was cleared")
	}
}

// TestNodeScope checks that a node alert carries the node in its key, and default-opened is a node alert for a port.
func TestNodeScope(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.raise(Event{Kind: "default-opened", Subject: Subject{Setting: "admin.tls", Port: "admin"}})
	f.raise(Event{Kind: "local-socket-unavailable"})
	for _, v := range f.active() {
		if v.Scope != NodeScope || v.Node != "node-1" {
			t.Errorf("node alert: %+v", v)
		}
	}
	if err := f.a.Clear(context.Background(), "local-socket-unavailable", Subject{}); err != nil {
		t.Fatal(err)
	}
	if n := len(f.active()); n != 1 {
		t.Errorf("active after the clear: %d", n)
	}
}

// TestHeldInMemory checks that a raise that cannot be written is kept and written by the next sweep.
func TestHeldInMemory(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.a.Raise(ctx, Event{Kind: "local-socket-unavailable"}); err == nil {
		t.Fatal("a raise with an ended context was written")
	}
	if !strings.Contains(f.logs.String(), "held in memory") {
		t.Errorf("log: %s", f.logs)
	}
	if _, err := f.a.Sweep(ctx); err == nil {
		t.Error("the sweep with an ended context wrote the alert")
	}
	if _, err := f.a.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v := f.only(); v.Kind != "local-socket-unavailable" {
		t.Errorf("written: %+v", v)
	}
	// A full list drops the next one with a line in the log.
	f.a.mu.Lock()
	for range maxPending {
		f.a.pending = append(f.a.pending, pendingWrite{run: func(context.Context) (Change, error) { return Change{}, nil }})
	}
	f.a.mu.Unlock()
	if err := f.a.Raise(ctx, Event{Kind: "local-socket-unavailable"}); err == nil ||
		!strings.Contains(f.logs.String(), "it is lost") {
		t.Errorf("full list: %v", err)
	}
}

// TestNewNeedsOptions checks the required options.
func TestNewNeedsOptions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, o := range []Options{{}, {Store: f.st}, {Store: f.st, Audit: f.log}} {
		if _, err := New(o); err == nil {
			t.Errorf("options %+v were accepted", o)
		}
	}
	a, err := New(Options{Store: f.st, Audit: f.log, Node: "n"})
	if err != nil || a.keep() != DefaultKeepEnded || a.now().IsZero() {
		t.Errorf("defaults: %v", err)
	}
}

// TestWriteFailsInTheTransaction checks that a write that the database refuses inside the transaction, here a time
// past the year 9999, fails the whole raise, fold, clear, or acknowledgment and changes nothing.
func TestWriteFailsInTheTransaction(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	damaged := pkg("m", "p", "1")
	f.raise(Event{Kind: "blob-damaged", Subject: damaged})
	f.raise(Event{Kind: "feed-update-failed", Subject: Subject{Type: "npm"}})
	f.raise(Event{Kind: "default-opened", Subject: Subject{Setting: "user.tls", Port: "user"}})
	var id string
	for _, v := range f.active() {
		if v.Kind == "blob-damaged" {
			id = v.ID
		}
	}
	f.a.now = func() time.Time { return time.Date(10001, 1, 1, 0, 0, 0, 0, time.UTC) }
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"insert":      func() error { return f.a.Raise(ctx, Event{Kind: "blob-damaged", Subject: pkg("m", "q", "1")}) },
		"fold":        func() error { return f.a.Raise(ctx, Event{Kind: "blob-damaged", Subject: damaged}) },
		"clear":       func() error { return f.a.Clear(ctx, "feed-update-failed", Subject{Type: "npm"}) },
		"clearExcept": func() error { return f.a.ClearExcept(ctx, "default-opened", nil) },
		"acknowledge": func() error {
			_, err := f.a.Acknowledge(ctx, admin(t, 2), []string{id}, "checked")
			return err
		},
	} {
		if err := call(); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	f.a.mu.Lock()
	f.a.pending = nil
	f.a.mu.Unlock()
	if n := len(f.active()); n != 3 {
		t.Errorf("%d active alerts, want the 3 of the start", n)
	}
	if v, err := f.a.Get(ctx, id); err != nil || v.Count != 1 {
		t.Errorf("the damaged alert %+v, %v", v, err)
	}
	if (refusal{ErrEnded}).Error() != ErrEnded.Error() {
		t.Error("a refusal has another text than its error")
	}
}

func TestLogKeepsOneLine(t *testing.T) {
	t.Parallel()
	if got := oneLine("a\r\nb\nc"); got != "abc" {
		t.Errorf("oneLine = %q, want %q", got, "abc")
	}
}
