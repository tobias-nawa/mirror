// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/store"
)

var start = time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)

// fixture is the alert state of node-1 on a new database, with a clock that a test moves.
type fixture struct {
	t    *testing.T
	st   *store.Store
	log  *audit.Log
	a    *Alerts
	logs *syncBuffer

	mu  sync.Mutex
	now time.Time
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	key := filepath.Join(filepath.Dir(dir), "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	l, err := audit.New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, st: st, log: l, logs: &syncBuffer{}, now: start}
	f.a, err = New(Options{Store: st, Audit: l, Node: "node-1", Now: f.clock,
		Logger: slog.New(slog.NewTextHandler(f.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fixture) advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
}

// event writes an audit log entry of an event by actor and returns it.
func (f *fixture) event(kind audit.Kind, actor audit.Actor) *audit.Entry {
	f.t.Helper()
	var e audit.Entry
	err := f.st.WriteAudit(context.Background(), func(w *store.AuditWriter) error {
		var err error
		e, err = f.log.Append(context.Background(), w, audit.Event{Time: f.clock(), Kind: kind, Actor: actor,
			Port: audit.AdminPort, Address: netip.MustParseAddr("192.0.2.7"), Mirror: "npm-main", Package: "p",
			Version: "1.0.0", File: "p-1.0.0.tgz", Code: "hash-mismatch"})
		return err
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return &e
}

func (f *fixture) raise(ev Event) {
	f.t.Helper()
	if err := f.a.Raise(context.Background(), ev); err != nil {
		f.t.Fatal(err)
	}
}

// active returns the active alerts of the node.
func (f *fixture) active() []View {
	f.t.Helper()
	v, _, err := f.a.Active(context.Background(), 10000)
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

// only returns the one active alert, or fails.
func (f *fixture) only() View {
	f.t.Helper()
	v := f.active()
	if len(v) != 1 {
		f.t.Fatalf("active alerts: %d, want 1: %+v", len(v), v)
	}
	return v[0]
}

// entries returns the audit log entries of kind, the newest first.
func (f *fixture) entries(kind audit.Kind) []audit.Entry {
	f.t.Helper()
	p, err := f.log.Query(context.Background(), audit.Filter{Kind: kind}, audit.Cursor{}, 500)
	if err != nil {
		f.t.Fatal(err)
	}
	return p.Entries
}

func pkg(mirror, name, version string) Subject {
	return Subject{Mirror: mirror, Type: "npm", Package: name, Version: version, File: name + "-" + version + ".tgz"}
}

func admin(t *testing.T, id int64) Acknowledger {
	t.Helper()
	p, err := Person(id, "admin", netip.MustParseAddr("192.0.2.9"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
