// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gosumdb

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/mod/sumdb/note"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/store"
)

// logBuffer collects the log lines of a test.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// openStore opens the database in dir, a copy of the migrated one on first use.
func openStore(t *testing.T, dir string) *store.Store {
	t.Helper()
	key, db := filepath.Join(dir, "database.key"), filepath.Join(dir, "data", "mirror.db")
	if _, err := os.Stat(key); errors.Is(err, fs.ErrNotExist) {
		return openCopy(t, db, key)
	}
	st, err := store.Open(db, key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func newStore(t *testing.T) *store.Store {
	t.Helper()
	st := openStore(t, t.TempDir())
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// setup is a fake database with both kinds of keys and a reader that pins them.
type setup struct {
	ed, ml keyPair
	f      *fakeDB
	logs   *logBuffer
}

func newSetup(t testing.TB) setup {
	t.Helper()
	s := setup{ed: ed25519Key(t), ml: mldsaKeyPair(t), logs: &logBuffer{}}
	s.f = newFakeDB(t, s.ed, s.ml)
	return s
}

func (s setup) reader(t *testing.T, st State, f *fakeDB) *DB {
	t.Helper()
	d, err := New(Options{State: st, Client: f.srv.Client(), URL: f.srv.URL + "/", Keys: []string{s.ed.vkey,
		s.ml.vkey}, Logger: slog.New(slog.NewTextHandler(s.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

const (
	mod = "example.com/Demo"
	ver = "v1.0.0"
)

func TestLookup(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, s setup)
		want    error // nil: the record of mod and ver
		log     string
	}{
		{name: "found", prepare: func(*testing.T, setup) {}},
		{name: "no record", prepare: func(_ *testing.T, s setup) {
			s.f.set(func(f *fakeDB) { delete(f.byKey, mod+"@"+ver) })
		}, want: ErrNoRecord},
		{name: "error status", prepare: func(_ *testing.T, s setup) {
			s.f.set(func(f *fakeDB) { f.status = 503 })
		}, want: ErrUnreachable, log: "cannot be reached"},
		{name: "server gone", prepare: func(_ *testing.T, s setup) { s.f.srv.Close() }, want: ErrUnreachable},
		{name: "answer too large", prepare: func(_ *testing.T, s setup) {
			s.f.set(func(f *fakeDB) { f.override = bytes.Repeat([]byte("x"), maxAnswer+1) })
		}, want: ErrUnreachable},
		{name: "malformed answer", prepare: func(_ *testing.T, s setup) {
			s.f.set(func(f *fakeDB) { f.override = []byte("1\nno blank line\n") })
		}, want: ErrUnverifiable, log: "fails a signature check"},
		{name: "tree head without the second signature", prepare: func(_ *testing.T, s setup) {
			s.f.set(func(f *fakeDB) { f.signers = f.signers[:1] })
		}, want: ErrUnverifiable},
		{name: "tree head without the first signature", prepare: func(_ *testing.T, s setup) {
			s.f.set(func(f *fakeDB) { f.signers = f.signers[1:] })
		}, want: ErrUnverifiable},
		{name: "tile not found", prepare: func(_ *testing.T, s setup) {
			s.f.set(func(f *fakeDB) { f.tileStatus = 404 })
		}, want: ErrUnverifiable, log: "fails a signature check"},
		{name: "tile rate limited", prepare: func(_ *testing.T, s setup) {
			s.f.set(func(f *fakeDB) { f.tileStatus = 429 })
		}, want: ErrUnreachable},
		{name: "wrong tile", prepare: func(_ *testing.T, s setup) {
			s.f.set(func(f *fakeDB) { f.badTiles = true })
		}, want: ErrUnverifiable},
		{name: "record of another version", prepare: func(t *testing.T, s setup) {
			s.f.addText(mod+"@"+ver, mod+" v9.9.9 "+h1("x")+"\n")
		}, want: ErrMisbehavior, log: "alert=" + AlertMisbehavior},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSetup(t)
			// Records before and after the one looked up, so the proofs have more than one level.
			for i := range 300 {
				s.f.add("example.com/m"+string(rune('a'+i%26)), "v0.0."+strconv.Itoa(i), "x")
			}
			want := s.f.add(mod, ver, "demo")
			s.f.add("example.com/after", ver, "after")
			tt.prepare(t, s)
			d := s.reader(t, newStore(t), s.f)
			got, err := d.Lookup(t.Context(), mod, ver)
			switch {
			case tt.want == nil && (err != nil || string(got) != want):
				t.Fatalf("Lookup = %q, %v; want %q", got, err, want)
			case tt.want != nil && (!errors.Is(err, tt.want) || !errors.Is(err, ecosystem.ErrNotFound) || got != nil):
				t.Fatalf("Lookup = %q, %v; want %v and ErrNotFound", got, err, tt.want)
			}
			if !strings.Contains(s.logs.String(), tt.log) {
				t.Errorf("log %q does not contain %q", s.logs.String(), tt.log)
			}
			if strings.Contains(s.logs.String(), mod) {
				t.Errorf("the log names the module: %q", s.logs.String())
			}
		})
	}
}

// TestFork checks that a tree head that does not extend the stored one blocks every lookup and raises one alert,
// and that the stored tree head stays.
func TestFork(t *testing.T) {
	t.Parallel()
	s := newSetup(t)
	s.f.add(mod, ver, "demo")
	st := newStore(t)
	if _, err := s.reader(t, st, s.f).Lookup(t.Context(), mod, ver); err != nil {
		t.Fatal(err)
	}
	stored, err := st.SumDBLatest(t.Context(), testName)
	if err != nil {
		t.Fatal(err)
	}
	// A second log with the same keys and other records: its tree heads do not extend the first one.
	fork := newFakeDB(t, s.ed, s.ml)
	fork.add(mod, "v0.1.0", "other")
	fork.add(mod, "v2.0.0", "evil")
	d := s.reader(t, st, fork)
	for _, v := range []string{"v2.0.0", ver} {
		if _, err := d.Lookup(t.Context(), mod, v); !errors.Is(err, ErrMisbehavior) {
			t.Fatalf("Lookup = %v, want ErrMisbehavior", err)
		}
	}
	if n := strings.Count(s.logs.String(), "alert="+AlertMisbehavior); n != 1 {
		t.Errorf("%d alerts, want 1: %s", n, s.logs.String())
	}
	// With Options.Alert the alert goes to the hook once, and this package writes no line of it.
	hooked := s.reader(t, st, fork)
	var calls []string
	hooked.alert = func(kind string, raised bool) { calls = append(calls, kind) }
	for range 2 {
		_, _ = hooked.Lookup(t.Context(), mod, "v2.0.0")
	}
	if len(calls) != 1 || calls[0] != AlertMisbehavior ||
		strings.Count(s.logs.String(), "alert="+AlertMisbehavior) != 1 {
		t.Errorf("hook calls %q; log:\n%s", calls, s.logs.String())
	}
	if n := fork.requests.Load(); n == 0 {
		t.Error("the forked database was not asked")
	}
	after, err := st.SumDBLatest(t.Context(), testName)
	if err != nil || !bytes.Equal(after, stored) {
		t.Errorf("the stored tree head changed: %v", err)
	}
}

// TestForkLeavesNoTiles checks that the tiles of a forked tree are not stored: they have the names of the tiles of
// the real log, and would break every later lookup against it.
func TestForkLeavesNoTiles(t *testing.T) {
	t.Parallel()
	s := newSetup(t)
	s.f.add(mod, ver, "demo")
	dir := t.TempDir()
	st := openStore(t, dir)
	if _, err := s.reader(t, st, s.f).Lookup(t.Context(), mod, ver); err != nil {
		t.Fatal(err)
	}
	fork := newFakeDB(t, s.ed, s.ml)
	fork.add(mod, "v0.1.0", "other")
	fork.add(mod, "v2.0.0", "evil")
	if _, err := s.reader(t, st, fork).Lookup(t.Context(), mod, "v2.0.0"); !errors.Is(err, ErrMisbehavior) {
		t.Fatalf("Lookup in the fork = %v, want ErrMisbehavior", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openStore(t, dir)
	t.Cleanup(func() { _ = st.Close() })
	s.f.add("example.com/new", ver, "new")
	if _, err := s.reader(t, st, s.f).Lookup(t.Context(), "example.com/new", ver); err != nil {
		t.Fatalf("Lookup in the real log after the fork: %v", err)
	}
}

// TestInvalidPath checks that a module path or version the database cannot name sends no request and is logged as
// such.
func TestInvalidPath(t *testing.T) {
	t.Parallel()
	for _, c := range [][2]string{{"example.com/x?y", ver}, {"../x", ver}, {mod, "v1.0.0/../../tile"}} {
		s := newSetup(t)
		_, err := s.reader(t, newStore(t), s.f).Lookup(t.Context(), c[0], c[1])
		if !errors.Is(err, ErrNoRecord) || s.f.requests.Load() != 0 {
			t.Errorf("%s@%s: Lookup = %v after %d requests, want ErrNoRecord and none", c[0], c[1], err,
				s.f.requests.Load())
		}
		if !strings.Contains(s.logs.String(), "cannot be looked up") {
			t.Errorf("%s@%s: log %q does not name the invalid path", c[0], c[1], s.logs.String())
		}
	}
}

// TestRestart checks that the tree head and the answers are kept in the database: after a restart a lookup that
// was verified before needs no request, and a fork is still found.
func TestRestart(t *testing.T) {
	t.Parallel()
	s := newSetup(t)
	s.f.add(mod, ver, "demo")
	dir := t.TempDir()
	st := openStore(t, dir)
	want, err := s.reader(t, st, s.f).Lookup(t.Context(), mod, ver)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openStore(t, dir)
	t.Cleanup(func() { _ = st.Close() })
	before := s.f.requests.Load()
	got, err := s.reader(t, st, s.f).Lookup(t.Context(), mod, ver)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("Lookup after restart = %q, %v; want %q", got, err, want)
	}
	if n := s.f.requests.Load() - before; n != 0 {
		t.Errorf("%d requests after the restart, want 0", n)
	}
	fork := newFakeDB(t, s.ed, s.ml)
	fork.add(mod, "v0.0.1", "other")
	fork.add(mod, "v0.0.2", "demo")
	if _, err := s.reader(t, st, fork).Lookup(t.Context(), mod, "v0.0.2"); !errors.Is(err, ErrMisbehavior) {
		t.Fatalf("Lookup in a fork after restart = %v, want ErrMisbehavior", err)
	}
}

// TestNoRollback checks that an older tree head of the same log is accepted for its record and does not replace the
// stored one.
func TestNoRollback(t *testing.T) {
	t.Parallel()
	s := newSetup(t)
	s.f.add("example.com/first", ver, "first")
	s.f.add(mod, ver, "demo")
	st := newStore(t)
	d := s.reader(t, st, s.f)
	if _, err := d.Lookup(t.Context(), mod, ver); err != nil {
		t.Fatal(err)
	}
	stored, err := st.SumDBLatest(t.Context(), testName)
	if err != nil {
		t.Fatal(err)
	}
	s.f.set(func(f *fakeDB) { f.size = 1 })
	if _, err := d.Lookup(t.Context(), "example.com/first", ver); err != nil {
		t.Fatal(err)
	}
	after, err := st.SumDBLatest(t.Context(), testName)
	if err != nil || !bytes.Equal(after, stored) {
		t.Errorf("the stored tree head changed: %v", err)
	}
}

// TestNewRecordOfAVersion checks that a later record of the same version in the same log is returned: the core then
// compares it with the hash record.
func TestNewRecordOfAVersion(t *testing.T) {
	t.Parallel()
	s := newSetup(t)
	s.f.add(mod, ver, "demo")
	d := s.reader(t, newStore(t), s.f)
	first, err := d.Lookup(t.Context(), mod, ver)
	if err != nil {
		t.Fatal(err)
	}
	want := s.f.add(mod, ver, "changed")
	d = s.reader(t, newStore(t), s.f)
	got, err := d.Lookup(t.Context(), mod, ver)
	if err != nil || string(got) != want || bytes.Equal(got, first) {
		t.Fatalf("Lookup = %q, %v; want %q", got, err, want)
	}
}

func TestCanceled(t *testing.T) {
	t.Parallel()
	s := newSetup(t)
	s.f.add(mod, ver, "demo")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := s.reader(t, newStore(t), s.f).Lookup(ctx, mod, ver)
	if !errors.Is(err, context.Canceled) || errors.Is(err, ecosystem.ErrNotFound) {
		t.Fatalf("Lookup = %v, want context.Canceled only", err)
	}
}

func TestPinnedKeys(t *testing.T) {
	t.Parallel()
	d, err := New(Options{State: newStore(t), Client: newFakeDB(t).srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if d.name != Host || d.url != DefaultURL || len(d.cosigners) != 1 {
		t.Errorf("name %q, URL %q, %d cosigners", d.name, d.url, len(d.cosigners))
	}
	for _, k := range Keys {
		if v, err := note.NewVerifier(k); err != nil || v.Name() != Host {
			t.Errorf("key %.30s: %v", k, err)
		}
	}
	if _, err := NewClient(); err != nil {
		t.Fatal(err)
	}
}

func TestNewRefuses(t *testing.T) {
	t.Parallel()
	s := newSetup(t)
	st, c := newStore(t), s.f.srv.Client()
	tests := []Options{
		{Client: c},
		{State: st},
		{State: st, Client: c, Keys: []string{"not a key"}},
		{State: st, Client: c, Keys: []string{s.ed.vkey, Keys[0]}},
	}
	for i, opts := range tests {
		if _, err := New(opts); err == nil {
			t.Errorf("case %d: New accepted %+v", i, opts)
		}
	}
}
