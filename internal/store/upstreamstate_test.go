// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestSumDBLatest(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const name = "sum.golang.org"
	if _, err := s.SumDBLatest(ctx, name); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SumDBLatest before the first tree head: %v, want ErrNotFound", err)
	}
	v1, v2 := []byte("tree 10"), []byte("tree 20")
	steps := []struct {
		name      string
		old, next []byte
		size      int64
		wantErr   error // nil: success; errAny: any error
	}{
		{name: "old given, none stored", old: v1, next: v2, size: 20, wantErr: ErrConflict},
		{name: "first", next: v1, size: 10},
		{name: "first again", next: v2, size: 20, wantErr: ErrConflict},
		{name: "wrong old", old: v2, next: v2, size: 20, wantErr: ErrConflict},
		{name: "same size", old: v1, next: v2, size: 10, wantErr: errAny},
		{name: "smaller", old: v1, next: v2, size: 9, wantErr: errAny},
		{name: "larger", old: v1, next: v2, size: 20},
	}
	for _, st := range steps {
		err := s.SwapSumDBLatest(ctx, name, st.old, st.next, st.size)
		switch {
		case st.wantErr == nil && err != nil,
			st.wantErr == errAny && err == nil,
			st.wantErr != nil && st.wantErr != errAny && !errors.Is(err, st.wantErr):
			t.Fatalf("%s: SwapSumDBLatest = %v, want %v", st.name, err, st.wantErr)
		}
	}
	if got, err := s.SumDBLatest(ctx, name); err != nil || !bytes.Equal(got, v2) {
		t.Fatalf("SumDBLatest = %q, %v; want %q", got, err, v2)
	}
	for _, q := range []string{"DELETE FROM sumdb_latest", "UPDATE sumdb_latest SET size = 5",
		"UPDATE sumdb_latest SET name = 'other', size = 99"} {
		if _, err := s.db.writable.ExecContext(ctx, q); err == nil {
			t.Errorf("%s: the schema allowed it", q)
		}
	}
}

// TestSumDBLatestNotReplaced checks that an insert cannot replace the stored tree head: REPLACE deletes the row
// without the delete trigger and inserts a new one without the update trigger.
func TestSumDBLatestNotReplaced(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	want := []byte("tree 20")
	if err := s.SwapSumDBLatest(ctx, "n", nil, want, 20); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"INSERT OR REPLACE INTO sumdb_latest (name, size, note) VALUES ('n', 5, X'6f6c64')",
		"REPLACE INTO sumdb_latest (name, size, note) VALUES ('n', 4, X'6f6c64')",
		"INSERT INTO sumdb_latest (name, size, note) VALUES ('n', 5, X'6f6c64') " +
			"ON CONFLICT (name) DO UPDATE SET size = excluded.size, note = excluded.note",
	} {
		if _, err := s.db.writable.ExecContext(ctx, q); err == nil {
			t.Errorf("%.40s: the schema allowed it", q)
		}
	}
	if got, err := s.SumDBLatest(ctx, "n"); err != nil || !bytes.Equal(got, want) {
		t.Errorf("SumDBLatest = %q, %v; want %q", got, err, want)
	}
}

// errAny stands for any error in a table.
var errAny = errors.New("any error")

func TestSumDBCache(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const file = "sum.golang.org/tile/8/0/001"
	if _, err := s.SumDBCache(ctx, file); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SumDBCache of a missing answer: %v, want ErrNotFound", err)
	}
	for _, data := range []string{"first", "second"} {
		if err := s.PutSumDBCache(ctx, file, []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.SumDBCache(ctx, file); err != nil || string(got) != "first" {
		t.Fatalf("SumDBCache = %q, %v; want the first answer", got, err)
	}
}

func TestSumDBClosed(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SumDBLatest(ctx, "x"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("SumDBLatest on a closed store: %v", err)
	}
	if err := s.SwapSumDBLatest(ctx, "x", nil, []byte("n"), 1); err == nil {
		t.Error("SwapSumDBLatest on a closed store succeeded")
	}
	if _, err := s.SumDBCache(ctx, "x"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("SumDBCache on a closed store: %v", err)
	}
	if err := s.PutSumDBCache(ctx, "x", []byte("d")); err == nil {
		t.Error("PutSumDBCache on a closed store succeeded")
	}
}

// Beyond the limit, the index paths that never served a package go first, oldest first, then the ones that served
// one least recently; the path recorded last stays. Other scopes keep their own.
func TestIndexPaths(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	a := IndexScope{Type: "apt", Mirror: "debian", Upstream: "https://deb.example/debian/"}
	b := IndexScope{Type: "apt", Mirror: "debian", Upstream: "https://other.example/"}
	if got, err := s.IndexPaths(ctx, a, 4); err != nil || len(got) != 0 {
		t.Fatalf("IndexPaths before the first = %v, %v", got, err)
	}
	steps := []struct {
		dir  string
		used bool
		want string // the folders kept, in order
	}{
		{"u1", true, "u1"}, {"u2", true, "u2 u1"}, {"n1", false, "u2 u1 n1"}, {"n2", false, "u2 u1 n2 n1"},
		{"n3", false, "u2 u1 n3 n2"}, {"u1", true, "u1 u2 n3 n2"}, {"n4", false, "u1 u2 n4 n3"},
		{"u3", true, "u3 u1 u2 n4"}, {"u4", true, "u4 u3 u1 u2"}, {"u5", true, "u5 u4 u3 u1"},
		{"n5", false, "u5 u4 u3 n5"}, {"n6", false, "u5 u4 u3 n6"}, {"u3", false, "u5 u4 u3 n6"},
	}
	for i, st := range steps {
		if err := s.RecordIndexPath(ctx, a, IndexPath{Dir: st.dir, Path: st.dir + "/P" + string(rune('a'+i)),
			Used: st.used}, 4); err != nil {
			t.Fatal(err)
		}
		if got := indexDirs(t, s, a); got != st.want {
			t.Fatalf("after %s: %s, want %s", st.dir, got, st.want)
		}
	}
	if got, _ := s.IndexPaths(ctx, a, 4); got[2] != (IndexPath{Dir: "u3", Path: "u3/Pm", Used: true}) {
		t.Errorf("a record without Used changed the path or lost the mark: %+v", got[2])
	}
	if err := s.RecordIndexPath(ctx, b, IndexPath{Path: "Packages"}, 4); err != nil {
		t.Fatal(err)
	}
	if got := indexDirs(t, s, b); got != "" {
		t.Errorf("the other upstream = %q", got)
	}
	for _, bad := range []struct {
		sc  IndexScope
		max int
	}{{IndexScope{Type: "apt", Mirror: "debian"}, 4}, {a, 0}} {
		if err := s.RecordIndexPath(ctx, bad.sc, IndexPath{Path: "x"}, bad.max); err == nil {
			t.Errorf("RecordIndexPath(%+v, max %d) passed", bad.sc, bad.max)
		}
	}
}

// indexDirs returns the folders of the scope, in order, joined by spaces.
func indexDirs(t *testing.T, s *Store, sc IndexScope) string {
	t.Helper()
	got, err := s.IndexPaths(t.Context(), sc, 100)
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, p := range got {
		dirs = append(dirs, p.Dir)
	}
	return strings.Join(dirs, " ")
}
