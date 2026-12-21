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

func TestScrubProgress(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if p, err := s.ScrubProgress(ctx); err != nil || p != (ScrubProgress{}) {
		t.Fatalf("ScrubProgress before the first pass = %+v, %v", p, err)
	}
	start := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	sum := strings.Repeat("ab", 32)
	steps := []ScrubProgress{
		{PassStartedAt: start, Area: "blobs", Percent: 0},
		{PassStartedAt: start, Area: "blobs", After: sum, Percent: 67},
		{LastStartedAt: start, LastFinishedAt: start.Add(time.Hour)},
		{PassStartedAt: start.Add(7 * 24 * time.Hour), Area: "quarantine", LastStartedAt: start,
			LastFinishedAt: start.Add(time.Hour), Percent: 100},
	}
	for _, want := range steps {
		if err := s.PutScrubProgress(ctx, want); err != nil {
			t.Fatalf("PutScrubProgress(%+v): %v", want, err)
		}
		if got, err := s.ScrubProgress(ctx); err != nil || got != want {
			t.Fatalf("ScrubProgress = %+v, %v; want %+v", got, err, want)
		}
	}
}

func TestScrubProgressRefused(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	start := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	for name, p := range map[string]ScrubProgress{
		"pass without area":        {PassStartedAt: start},
		"area without pass":        {Area: "blobs"},
		"unknown area":             {PassStartedAt: start, Area: "tmp"},
		"upper-case sum":           {PassStartedAt: start, Area: "blobs", After: strings.Repeat("AB", 32)},
		"short sum":                {PassStartedAt: start, Area: "blobs", After: "ab"},
		"over 100 percent":         {PassStartedAt: start, Area: "blobs", Percent: 101},
		"negative percent":         {PassStartedAt: start, Area: "blobs", Percent: -1},
		"last pass without end":    {LastStartedAt: start},
		"time out of range":        {PassStartedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), Area: "blobs"},
		"last end without a start": {LastFinishedAt: start},
	} {
		if err := s.PutScrubProgress(ctx, p); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
	for _, q := range []string{
		"INSERT INTO scrub_progress (id, percent) VALUES (2, 0)",
		"INSERT INTO scrub_progress (id, area, percent) VALUES (1, 'blobs', 0)",
		"INSERT INTO scrub_progress (id, after_sha256, percent) VALUES (1, '" + strings.Repeat("ab", 32) + "', 0)",
		"INSERT INTO scrub_progress (id, percent, last_started_at) VALUES (1, 0, 5)",
	} {
		if _, err := s.db.writable.ExecContext(ctx, q); err == nil {
			t.Errorf("%.60s: the schema allowed it", q)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ScrubProgress(ctx); err == nil {
		t.Error("ScrubProgress on a closed store succeeded")
	}
	if err := s.PutScrubProgress(ctx, ScrubProgress{}); err == nil {
		t.Error("PutScrubProgress on a closed store succeeded")
	}
}
