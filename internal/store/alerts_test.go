// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"
)

var alertTime = time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)

// farTime is outside the years the database takes.
var farTime = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)

func sampleAlert(id, subject string) Alert {
	return Alert{ID: id, Kind: "hash-mismatch", Severity: "warning", Scope: "cluster", Node: "node-1",
		SubjectKey: sha256.Sum256([]byte(subject)), Subject: []byte(subject), RaisedAt: alertTime,
		LastSeenAt: alertTime}
}

// alertID returns the id of alert number i: 24 hex digits.
func alertID(i int) string {
	return "a0000000000000000000" + strconv.FormatInt(int64(0x1000+i), 16)
}

// writeAlerts runs fn with the alert writer in one transaction of s.
func writeAlerts(t *testing.T, s *Store, fn func(w *AlertWriter) error) error {
	t.Helper()
	return s.WriteAudit(context.Background(), func(w *AuditWriter) error { return fn(w.Alerts()) })
}

func mustWriteAlerts(t *testing.T, s *Store, fn func(w *AlertWriter) error) {
	t.Helper()
	if err := writeAlerts(t, s, fn); err != nil {
		t.Fatal(err)
	}
}

// TestAlertLifecycle writes an alert, folds an event into it, links entries and causes, ends it, and deletes it.
func TestAlertLifecycle(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	a := sampleAlert(alertID(1), `{"mirror":"npm-main","package":"left-pad"}`)
	a.RaiseEntryNode, a.RaiseEntrySeq = "node-1", 7
	mustWriteAlerts(t, s, func(w *AlertWriter) error { return foldAndLink(ctx, w, a) })
	mustWriteAlerts(t, s, func(w *AlertWriter) error {
		checkFolded(t, w, a)
		return nil
	})
	if refs, err := s.AlertEvents(ctx, a.ID); err != nil || len(refs) != 2 || refs[1].Seq != 8 {
		t.Errorf("events %+v, %v", refs, err)
	}
	mustWriteAlerts(t, s, func(w *AlertWriter) error {
		return w.End(ctx, a.ID, AlertAcknowledged, alertTime.Add(time.Hour), "user:3", "checked")
	})
	got, err := s.Alert(ctx, a.ID)
	if err != nil || got.State != AlertAcknowledged || got.AcknowledgedBy != "user:3" || got.Note != "checked" ||
		!got.EndedAt.Equal(alertTime.Add(time.Hour)) {
		t.Errorf("ended %+v, %v", got, err)
	}
	checkDeleted(t, s, a.ID)
}

// foldAndLink writes a, counts one more event of it, and links entries and causes, each one twice.
func foldAndLink(ctx context.Context, w *AlertWriter, a Alert) error {
	if err := w.Insert(ctx, a); err != nil {
		return err
	}
	if err := w.Seen(ctx, a.ID, alertTime.Add(time.Minute), "critical", 1); err != nil {
		return err
	}
	for _, seq := range []int64{7, 7, 8} {
		if _, err := w.Link(ctx, a.ID, AlertRef{Node: "node-1", Seq: seq}); err != nil {
			return err
		}
	}
	for _, c := range []string{"user:2", "user:1", "user:2"} {
		if err := w.AddCause(ctx, a.ID, c); err != nil {
			return err
		}
	}
	return nil
}

// checkFolded checks the alert that foldAndLink wrote.
func checkFolded(t *testing.T, w *AlertWriter, a Alert) {
	t.Helper()
	ctx := context.Background()
	got, err := w.Active(ctx, a.SubjectKey)
	if err != nil || got.Count != 2 || got.Severity != "critical" || got.RaiseEntrySeq != 7 {
		t.Errorf("active %+v, %v", got, err)
	}
	causes, err := w.Causes(ctx, a.ID)
	if err != nil || len(causes) != 2 || causes[0] != "user:1" {
		t.Errorf("causes %v, %v", causes, err)
	}
	if n, err := w.CountActive(ctx, "hash-mismatch", "npm-main", [32]byte{}); err != nil || n != 1 {
		t.Errorf("count %d, %v", n, err)
	}
	if n, err := w.CountActive(ctx, "hash-mismatch", "", [32]byte{}); err != nil || n != 0 {
		t.Errorf("count without a mirror %d, %v", n, err)
	}
}

// checkDeleted checks that the alert id, which ended at alertTime plus an hour, is kept until then and deleted
// after, with its links.
func checkDeleted(t *testing.T, s *Store, id string) {
	t.Helper()
	ctx := context.Background()
	if n, err := s.DeleteEndedAlerts(ctx, alertTime.Add(time.Hour)); err != nil || n != 0 {
		t.Errorf("deleted %d at the end, %v", n, err)
	}
	if n, err := s.DeleteEndedAlerts(ctx, alertTime.Add(2*time.Hour)); err != nil || n != 1 {
		t.Errorf("deleted %d after the end, %v", n, err)
	}
	if _, err := s.Alert(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("after the deletion: %v", err)
	}
	if refs, err := s.AlertEvents(ctx, id); err != nil || len(refs) != 0 {
		t.Errorf("events after the deletion %+v, %v", refs, err)
	}
}

// TestAlertRules checks the rules of the tables: one active alert per subject key, no change of an ended alert, no
// lower severity, no deletion of an active alert, and at most 100 links.
func TestAlertRules(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	a := sampleAlert(alertID(1), `{"mirror":"m"}`)
	mustWriteAlerts(t, s, func(w *AlertWriter) error {
		if err := w.Insert(ctx, a); err != nil {
			return err
		}
		if _, err := w.Link(ctx, a.ID, AlertRef{Node: "node-1", Seq: 1}); err != nil {
			return err
		}
		return w.AddCause(ctx, a.ID, "local:ops")
	})
	checkConstraints(t, s, a)
	for name, fn := range map[string]func(w *AlertWriter) error{
		"second active": func(w *AlertWriter) error { return w.Insert(ctx, sampleAlert(alertID(2), `{"mirror":"m"}`)) },
		"severity down": func(w *AlertWriter) error { return w.Seen(ctx, a.ID, alertTime, "info", 1) },
		"bad time":      func(w *AlertWriter) error { return w.Seen(ctx, a.ID, farTime, "warning", 1) },
		"bad insert":    func(w *AlertWriter) error { return w.Insert(ctx, Alert{ID: alertID(3)}) },
		"bad end":       func(w *AlertWriter) error { return w.End(ctx, a.ID, AlertCleared, farTime, "", "") },
		"no such alert": func(w *AlertWriter) error { return w.End(ctx, alertID(9), AlertCleared, alertTime, "", "") },
		"delete active": func(w *AlertWriter) error {
			_, err := w.tx.ExecContext(ctx, "DELETE FROM alerts WHERE id = ?", a.ID)
			return err
		},
	} {
		if err := writeAlerts(t, s, fn); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	mustWriteAlerts(t, s, func(w *AlertWriter) error {
		for i := 1; i < MaxAlertEvents+1; i++ {
			ok, err := w.Link(ctx, a.ID, AlertRef{Node: "node-1", Seq: int64(i + 1)})
			if err != nil || ok != (i < MaxAlertEvents) {
				t.Errorf("link %d: %v, %v", i, ok, err)
			}
		}
		return w.End(ctx, a.ID, AlertCleared, alertTime.Add(-time.Hour), "", "")
	})
	got, err := s.Alert(ctx, a.ID)
	if err != nil || !got.EndedAt.Equal(alertTime) {
		t.Errorf("an end before the raise: %+v, %v", got, err)
	}
	seen := func(w *AlertWriter) error { return w.Seen(ctx, a.ID, alertTime, "critical", 1) }
	if err := writeAlerts(t, s, seen); err == nil {
		t.Error("an ended alert counted an event")
	}
	if _, err := s.DeleteEndedAlerts(ctx, farTime); err == nil {
		t.Error("a deletion with a zero time ran")
	}
	if _, err := s.Alert(ctx, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id: %v", err)
	}
}

// checkConstraints checks the rules that keep what an acknowledgment depends on: the causes and the events of an
// active alert are never deleted, and a cause and the one who acknowledges are a person or an operator, never a
// token. Each refusal is a constraint error, which a retry never passes.
func checkConstraints(t *testing.T, s *Store, a Alert) {
	t.Helper()
	ctx := context.Background()
	exec := func(query string) func(w *AlertWriter) error {
		return func(w *AlertWriter) error {
			_, err := w.tx.ExecContext(ctx, query, a.ID)
			return err
		}
	}
	for name, fn := range map[string]func(w *AlertWriter) error{
		"delete cause":     exec("DELETE FROM alert_causes WHERE alert_id = ?"),
		"delete event":     exec("DELETE FROM alert_events WHERE alert_id = ?"),
		"cause of a token": func(w *AlertWriter) error { return w.AddCause(ctx, a.ID, "token:t1") },
		"empty user":       func(w *AlertWriter) error { return w.AddCause(ctx, a.ID, "user:") },
		"ack by a token": func(w *AlertWriter) error {
			return w.End(ctx, a.ID, AlertAcknowledged, alertTime, "token:t1", "checked")
		},
	} {
		if err := writeAlerts(t, s, fn); !IsConstraint(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if IsConstraint(errors.New("other")) || IsConstraint(nil) {
		t.Error("IsConstraint of an error that is not one")
	}
}

// TestAlertReads checks the list with its filters and cursor, and the active alerts of a node.
func TestAlertReads(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	mustWriteAlerts(t, s, func(w *AlertWriter) error { return fourAlerts(ctx, w) })
	mustWriteAlerts(t, s, func(w *AlertWriter) error {
		of, err := w.ActiveOfKind(ctx, "hash-mismatch")
		if err != nil || len(of) != 3 || of[0].ID != alertID(0) {
			t.Errorf("of kind %+v, %v", of, err)
		}
		if got, err := w.Alert(ctx, alertID(2)); err != nil || got.ID != alertID(2) {
			t.Errorf("alert %+v, %v", got, err)
		}
		return w.End(ctx, alertID(0), AlertCleared, alertTime.Add(time.Hour), "", "")
	})
	page, err := s.Alerts(ctx, AlertFilter{Kind: "hash-mismatch"}, AlertCursor{}, 2)
	if err != nil || len(page) != 2 || page[0].ID != alertID(2) {
		t.Fatalf("first page %+v, %v", page, err)
	}
	next, err := s.Alerts(ctx, AlertFilter{Kind: "hash-mismatch"},
		AlertCursor{RaisedAt: page[1].RaisedAt, ID: page[1].ID}, 2)
	if err != nil || len(next) != 1 || next[0].ID != alertID(0) {
		t.Errorf("second page %+v, %v", next, err)
	}
	checkFilters(t, s)
}

// checkFilters checks the filters of the list and the active alerts of each node after fourAlerts and an end.
func checkFilters(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	f := AlertFilter{State: AlertActive, Since: alertTime.Add(time.Minute), Until: alertTime.Add(3 * time.Minute)}
	if got, err := s.Alerts(ctx, f, AlertCursor{}, 10); err != nil || len(got) != 2 {
		t.Errorf("filtered %+v, %v", got, err)
	}
	for node, want := range map[string]int{"node-1": 2, "node-2": 3} {
		if got, err := s.ActiveAlerts(ctx, node, 10); err != nil || len(got) != want {
			t.Errorf("active of %s: %d, %v", node, len(got), err)
		}
	}
	if got, err := s.ActiveAlerts(ctx, "node-2", 1); err != nil || len(got) != 1 || got[0].ID != alertID(1) {
		t.Errorf("active with a limit: %+v, %v", got, err)
	}
	counts, err := s.ActiveCounts(ctx, "node-2")
	want := []AlertCount{{Kind: "blob-damaged", Severity: "warning", Count: 1, Newest: alertTime.Add(3 * time.Minute)},
		{Kind: "hash-mismatch", Severity: "warning", Count: 2, Newest: alertTime.Add(2 * time.Minute)}}
	if err != nil || !reflect.DeepEqual(counts, want) {
		t.Errorf("counts %+v, %v", counts, err)
	}
	ended, err := s.LastEnded(ctx, "node-2")
	if err != nil || len(ended) != 1 || !ended["hash-mismatch"].Equal(alertTime.Add(time.Hour)) {
		t.Errorf("ended %v, %v", ended, err)
	}
}

// fourAlerts writes three cluster alerts hash-mismatch and one node alert blob-damaged of node-2, a minute apart.
func fourAlerts(ctx context.Context, w *AlertWriter) error {
	for i := range 4 {
		a := sampleAlert(alertID(i), `{"n":`+strconv.Itoa(i)+`}`)
		a.RaisedAt = alertTime.Add(time.Duration(i) * time.Minute)
		a.LastSeenAt = a.RaisedAt
		if i == 3 {
			a.Kind, a.Scope, a.Node = "blob-damaged", "node", "node-2"
		}
		if err := w.Insert(ctx, a); err != nil {
			return err
		}
	}
	return nil
}

// TestHasUnreadableFeedRecord checks the query of the feed alert on entries with and without the mark.
func TestHasUnreadableFeedRecord(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	err := s.WriteAgreed(ctx, func(a *Agreed) error {
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO feed_records (ecosystem, id, modified) VALUES
			('npm', 'MAL-1', 0), ('PyPI', 'MAL-2', 0)`); err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO feed_entries (ecosystem, id, type, name, data) VALUES
			('npm', 'MAL-1', 'npm', 'evil', '{"unreadable":true}'), ('PyPI', 'MAL-2', 'pypi', 'x', '{}')`); err != nil {
			return err
		}
		for eco, want := range map[string]bool{"npm": true, "PyPI": false, "Go": false} {
			if got, err := a.HasUnreadableFeedRecord(ctx, eco); err != nil || got != want {
				t.Errorf("%s: %v, %v; want %v", eco, got, err, want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestAlertReadErrors checks that each read and write returns the error of a database call that fails: an ended
// context for the reads of the store, and a dropped table in a transaction that is rolled back for the writer.
func TestAlertReadErrors(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, call := range map[string]func() error{
		"Alert":        func() error { _, err := s.Alert(ctx, alertID(1)); return err },
		"Alerts":       func() error { _, err := s.Alerts(ctx, AlertFilter{}, AlertCursor{}, 1); return err },
		"ActiveAlerts": func() error { _, err := s.ActiveAlerts(ctx, "node-1", 1); return err },
		"ActiveCounts": func() error { _, err := s.ActiveCounts(ctx, "node-1"); return err },
		"LastEnded":    func() error { _, err := s.LastEnded(ctx, "node-1"); return err },
		"AlertEvents":  func() error { _, err := s.AlertEvents(ctx, alertID(1)); return err },
	} {
		if err := call(); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	bg := context.Background()
	far := sampleAlert(alertID(1), `{}`)
	far.LastSeenAt = farTime
	rollback := errors.New("roll back")
	for name, c := range map[string]struct {
		table string
		call  func(w *AlertWriter) error
	}{
		"Insert": {"", func(w *AlertWriter) error { return w.Insert(bg, far) }},
		"CountActive": {"alerts", func(w *AlertWriter) error {
			_, err := w.CountActive(bg, "k", "", [32]byte{})
			return err
		}},
		"Link": {"alert_events", func(w *AlertWriter) error {
			_, err := w.Link(bg, alertID(1), AlertRef{})
			return err
		}},
		"AddCause": {"alert_causes", func(w *AlertWriter) error { return w.AddCause(bg, alertID(1), "user:1") }},
		"Causes": {"alert_causes", func(w *AlertWriter) error {
			_, err := w.Causes(bg, alertID(1))
			return err
		}},
	} {
		err := writeAlerts(t, s, func(w *AlertWriter) error {
			if c.table != "" {
				if _, err := w.tx.ExecContext(bg, "DROP TABLE "+c.table); err != nil {
					return err
				}
			}
			if err := c.call(w); err == nil {
				t.Errorf("%s: no error", name)
			}
			return rollback
		})
		if !errors.Is(err, rollback) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestAlertReadFaults fails each step of each read of the alerts once, also while the rows are read.
func TestAlertReadFaults(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	mustWriteAlerts(t, s, func(w *AlertWriter) error {
		if err := fourAlerts(ctx, w); err != nil {
			return err
		}
		if _, err := w.Link(ctx, alertID(1), AlertRef{Node: "node-1", Seq: 1}); err != nil {
			return err
		}
		if err := w.AddCause(ctx, alertID(1), "user:1"); err != nil {
			return err
		}
		return w.End(ctx, alertID(0), AlertCleared, alertTime.Add(time.Hour), "", "")
	})
	for name, op := range map[string]func(context.Context) error{
		"Alerts":       func(c context.Context) error { _, err := s.Alerts(c, AlertFilter{}, AlertCursor{}, 10); return err },
		"ActiveAlerts": func(c context.Context) error { _, err := s.ActiveAlerts(c, "node-2", 10); return err },
		"ActiveCounts": func(c context.Context) error { _, err := s.ActiveCounts(c, "node-2"); return err },
		"LastEnded":    func(c context.Context) error { _, err := s.LastEnded(c, "node-2"); return err },
		"AlertEvents":  func(c context.Context) error { _, err := s.AlertEvents(c, alertID(1)); return err },
		"Causes": func(c context.Context) error {
			return s.WriteAudit(ctx, func(w *AuditWriter) error { _, err := w.Alerts().Causes(c, alertID(1)); return err })
		},
	} {
		sweep(t, name, op)
	}
}
