// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

var start = time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)

// privateDir returns the name of a folder for the database that does not exist yet. store.Open refuses a folder
// that others can read, and the temporary folder of a test can be open to others. Open creates a missing folder
// private on every system, and this package may not import fileperm (docs/concepts/06-architecture.md). The key file
// goes next to the folder: CreateKey makes the file itself private.
func privateDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "data")
}

// newStore opens a new database in a private folder.
func newStore(t *testing.T) *store.Store {
	t.Helper()
	dir := privateDir(t)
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
	return st
}

func newLog(t *testing.T) *Log {
	t.Helper()
	l, err := New(context.Background(), newStore(t), "node-1")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// serve is the entry of a served file, i minutes after start.
func serve(i int) Event {
	return Event{
		Time: start.Add(time.Duration(i) * time.Minute), Kind: PackageServe, Actor: Token("ci1"),
		Port: RepositoryPort, Address: netip.MustParseAddr("203.0.113.20"), Mirror: "npm-main", Package: "vite",
		Version: "8.4.4", File: "vite-8.4.4.tgz", Code: "ok",
	}
}

// record appends e in a transaction of its own.
func record(l *Log, e Event) (Entry, error) {
	var got Entry
	err := l.st.WriteAudit(context.Background(), func(w *store.AuditWriter) error {
		var err error
		got, err = l.Append(context.Background(), w, e)
		return err
	})
	return got, err
}

func mustRecord(t *testing.T, l *Log, es ...Event) []Entry {
	t.Helper()
	var out []Entry
	for _, e := range es {
		got, err := record(l, e)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, got)
	}
	return out
}

func TestAppendAndRead(t *testing.T) {
	l := newLog(t)
	change := Event{
		Time: start, Kind: SettingChange, Actor: User(2), Port: AdminPort,
		Address: netip.MustParseAddr("::ffff:192.0.2.15"), Reason: "7 days for every PyPI mirror",
		Changes: []Change{{Key: "types.pypi.policy.cooldown", Old: "3d", New: "7d"}},
		Notes:   []Note{{Name: "alert", Value: "a-17"}},
	}
	written := mustRecord(t, l, change, serve(1))
	want := Entry{ID: 1, Node: "node-1", Seq: 1, Time: start, Kind: SettingChange, Actor: "user:2", Port: AdminPort,
		Address: "192.0.2.15", Reason: change.Reason, Hash: written[0].Hash,
		Details: []byte(`{"changes":[{"key":"types.pypi.policy.cooldown","old":"3d","new":"7d"}],` +
			`"notes":[{"name":"alert","value":"a-17"}]}`)}
	if !reflect.DeepEqual(written[0], want) {
		t.Errorf("Append returned\n%+v\nwant\n%+v", written[0], want)
	}
	if written[1].Seq != 2 || written[1].Prev != written[0].Hash || string(written[1].Details) != "{}" {
		t.Errorf("second entry %+v", written[1])
	}
	p, err := l.Query(context.Background(), Filter{}, Cursor{}, 0)
	if err != nil || p.More || !reflect.DeepEqual(p.Entries, []Entry{written[1], written[0]}) {
		t.Fatalf("Query: %+v, %v", p, err)
	}
	r, err := l.Verify(context.Background(), Filter{})
	if err != nil || r.Break != nil || r.Checked != 2 {
		t.Errorf("Verify: %+v, %v", r, err)
	}
}

// TestAppendWithTheChange writes an entry in the transaction of a change of agreed state: both commit, or neither.
func TestAppendWithTheChange(t *testing.T) {
	l := newLog(t)
	ctx := context.Background()
	stop := errors.New("stop")
	e := Event{Time: start, Kind: PolicyDeny, Actor: User(1), Port: AdminPort, Mirror: "npm-main", Package: "axios",
		Version: "1.14.1", Reason: "malicious dependency"}
	err := l.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if _, err := l.Append(ctx, a.AuditLog(), e); err != nil {
			return err
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("WriteAgreed: %v", err)
	}
	if p, err := l.Query(ctx, Filter{}, Cursor{}, 0); err != nil || len(p.Entries) != 0 {
		t.Fatalf("the entry of a failed change stayed: %+v, %v", p, err)
	}
	err = l.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		_, err := l.Append(ctx, a.AuditLog(), e)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if p, err := l.Query(ctx, Filter{Kind: PolicyDeny}, Cursor{}, 0); err != nil || len(p.Entries) != 1 {
		t.Fatalf("the entry of the change: %+v, %v", p, err)
	}
}

func TestNewRefuses(t *testing.T) {
	st := newStore(t)
	for _, node := range []string{"", "Node-1", "node_1", strings.Repeat("n", 65)} {
		if _, err := New(context.Background(), st, node); err == nil {
			t.Errorf("New with node id %q passed", node)
		}
	}
	dir := privateDir(t)
	key := filepath.Join(filepath.Dir(dir), "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	closed, err := store.Open(filepath.Join(dir, "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(context.Background(), closed, "node-1"); err == nil {
		t.Error("New on a closed store passed")
	}
}

func TestKinds(t *testing.T) {
	ks := Kinds()
	if !slices.IsSorted(ks) || len(slices.Compact(slices.Clone(ks))) != len(ks) {
		t.Errorf("the kinds are not sorted or not unique: %v", ks)
	}
	ks[0] = "changed"
	if Kinds()[0] == "changed" {
		t.Error("Kinds returns the list itself")
	}
	if !PackageServe.Known() || Kind("package.steal").Known() {
		t.Error("Known is wrong")
	}
	// A change of state and a pull are apart; a block and a login are neither.
	changes := ChangeKinds()
	if !slices.Contains(PullKinds(), QuarantineDownload) {
		t.Error("a download from quarantine is not a pull")
	}
	for _, k := range append(PullKinds(), PackageBlock, Login, LoginFail, Logout) {
		if slices.Contains(changes, k) {
			t.Errorf("%s is a change of state", k)
		}
	}
	if !slices.Contains(changes, TokenCreate) || !slices.Contains(changes, ExemptionGrant) ||
		len(changes) != len(ks)-7 {
		t.Errorf("the changes are %v", changes)
	}
	for _, k := range packageKinds {
		if !k.Known() {
			t.Errorf("package kind %s is not in the list", k)
		}
	}
}
