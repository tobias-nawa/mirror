// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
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

// TestUpdateCheck checks the one row of the daily update check: missing before the first write, then replaced by
// each write, with zero times as NULL, and refused values.
func TestUpdateCheck(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, err := s.UpdateCheck(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("before the first check: %v", err)
	}
	at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	first := UpdateCheck{Sequence: 17, CheckedAt: at, Outcome: "failed", Reason: "fetch: 502"}
	if err := s.PutUpdateCheck(ctx, first); err != nil {
		t.Fatal(err)
	}
	got, err := s.UpdateCheck(ctx)
	if err != nil || got.Sequence != 17 || got.Outcome != "failed" || !got.GoodAt.IsZero() || len(got.Revoked) != 0 ||
		!got.CheckedAt.Equal(at) {
		t.Fatalf("first: %+v %v", got, err)
	}
	second := UpdateCheck{Sequence: 20, Revoked: []string{"SHA256:x"}, CheckedAt: at, Outcome: "available",
		GoodAt: at, Version: "v0.4.2", Published: at.Add(-time.Hour), Offered: at.Add(time.Hour)}
	if err := s.PutUpdateCheck(ctx, second); err != nil {
		t.Fatal(err)
	}
	if got, err = s.UpdateCheck(ctx); err != nil || got.Version != "v0.4.2" || len(got.Revoked) != 1 ||
		!got.Offered.Equal(at.Add(time.Hour)) {
		t.Fatalf("second: %+v %v", got, err)
	}
}

// TestUpdateCheckRefuses checks the values that the row refuses, and a stored list that does not read.
func TestUpdateCheckRefuses(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	if err := s.PutUpdateCheck(ctx, UpdateCheck{CheckedAt: at, Outcome: "newest"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.writable.Exec("UPDATE update_check SET revoked = '{}'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateCheck(ctx); err == nil {
		t.Error("revoked keys that are no list passed")
	}
	for name, u := range map[string]UpdateCheck{
		"sequence":  {Sequence: 1 << 63, CheckedAt: at, Outcome: "newest"},
		"time":      {CheckedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), Outcome: "newest"},
		"outcome":   {CheckedAt: at, Outcome: "installed"},
		"long text": {CheckedAt: at, Outcome: "failed", Reason: strings.Repeat("a", 1001)},
	} {
		if err := s.PutUpdateCheck(ctx, u); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
}
