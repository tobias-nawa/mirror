// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"bytes"
	"errors"
	"slices"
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

// The index paths of a scope come newest first, one per folder, at most MaxIndexPaths of them; other scopes keep
// their own, and a removed mirror loses its paths.
func TestIndexPaths(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	a := IndexScope{Type: "apt", Mirror: "debian", Upstream: "https://deb.example/debian/"}
	b := IndexScope{Type: "apt", Mirror: "debian", Upstream: "https://other.example/"}
	if got, err := s.IndexPaths(ctx, a); err != nil || len(got) != 0 {
		t.Fatalf("IndexPaths before the first = %q, %v", got, err)
	}
	fillIndexPaths(t, s, a, b)
	got, err := s.IndexPaths(ctx, a)
	if err != nil || len(got) != MaxIndexPaths || got[0] != "dists/scb/Packages.xz" || got[1] != "dists/snc/Packages.gz" {
		t.Fatalf("IndexPaths = %d %q, %v", len(got), got[:min(3, len(got))], err)
	}
	if slices.Contains(got, "dists/saa/Packages.gz") || slices.Contains(got, "dists/sba/Packages.gz") {
		t.Errorf("an oldest path is kept: %q", got)
	}
	if got, err := s.IndexPaths(ctx, b); err != nil || len(got) != 1 || got[0] != "Packages" {
		t.Errorf("the other upstream = %q, %v", got, err)
	}
	if err := s.RecordIndexPath(ctx, IndexScope{Type: "apt", Mirror: "debian"}, "", "x"); err == nil {
		t.Error("a path without an upstream was stored")
	}
}

// fillIndexPaths records MaxIndexPaths + 2 folders in a, the folder "dists/scb/" again, and one path in b.
func fillIndexPaths(t *testing.T, s *Store, a, b IndexScope) {
	t.Helper()
	type rec struct {
		sc        IndexScope
		dir, path string
	}
	var recs []rec
	for i := range MaxIndexPaths + 2 {
		dir := "dists/s" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "/"
		recs = append(recs, rec{a, dir, dir + "Packages.gz"})
	}
	recs = append(recs, rec{a, "dists/scb/", "dists/scb/Packages.xz"}, rec{b, "", "Packages"})
	for _, r := range recs {
		if err := s.RecordIndexPath(t.Context(), r.sc, r.dir, r.path); err != nil {
			t.Fatal(err)
		}
	}
}
