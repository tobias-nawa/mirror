// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// scrubFrom runs a pass from p and returns the area and the name or stray of every finding.
func scrubFrom(t *testing.T, s *Store, p Position) []string {
	t.Helper()
	var out []string
	err := s.Scrub(context.Background(), ScrubOptions{Rate: 1 << 40, From: p, Visit: func(f Finding) error {
		out = append(out, f.Area.String()+" "+f.Digest.String()+f.Stray)
		return nil
	}})
	if err != nil {
		t.Fatalf("Scrub from %v: %v", p, err)
	}
	return out
}

func TestScrubFrom(t *testing.T) {
	s, dir := newStore(t)
	var names []Digest
	for _, c := range []string{"a", "b", "c", "d", "e"} {
		names = append(names, mustWrite(t, s, []byte(c)))
	}
	slices.SortFunc(names, func(a, b Digest) int { return strings.Compare(a.String(), b.String()) })
	q := mustWrite(t, s, []byte("quarantined"))
	if _, err := s.Quarantine(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	// A stray before the position is skipped with the files around it, one after it is reported.
	writeFile(t, filepath.Join(dir, dirBlobs, "00-stray"), "x")
	writeFile(t, filepath.Join(dir, dirBlobs, "zz-stray"), "x")

	all := scrubFrom(t, s, Position{})
	if len(all) != 8 {
		t.Fatalf("a whole pass: %q", all)
	}
	got := scrubFrom(t, s, Position{Area: AreaBlobs, After: names[2]})
	want := []string{"blobs " + names[3].String(), "blobs " + names[4].String(), "blobs zz-stray",
		"quarantine " + q.String()}
	if !slices.Equal(got, want) {
		t.Errorf("from the third blob:\n got %q\nwant %q", got, want)
	}
	if got := scrubFrom(t, s, Position{Area: AreaQuarantine}); !slices.Equal(got, want[3:]) {
		t.Errorf("from the start of quarantine: %q", got)
	}
	if got := scrubFrom(t, s, Position{Area: AreaQuarantine, After: q}); len(got) != 0 {
		t.Errorf("from the last file: %q", got)
	}
	if err := s.Scrub(context.Background(), ScrubOptions{Rate: 1, From: Position{Area: 7},
		Visit: func(Finding) error { return nil }}); err == nil {
		t.Error("a position in an unknown area was accepted")
	}
}

// TestScrubRateChanges lowers the rate after the first file: the second file is read at the new rate.
func TestScrubRateChanges(t *testing.T) {
	s, _ := newStore(t)
	for _, c := range []byte("ab") {
		mustWrite(t, s, bytes.Repeat([]byte{c}, 40<<10))
	}
	limit := NewRateLimit(1 << 40)
	var first time.Time
	err := s.Scrub(context.Background(), ScrubOptions{Limit: limit, Visit: func(Finding) error {
		if first.IsZero() {
			first = time.Now()
			limit.Set(100 << 10)
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	// 44 KiB at 100 KiB per second take more than 0.4 seconds.
	if took := time.Since(first); took < 400*time.Millisecond {
		t.Errorf("the second file took %v after the rate was lowered", took)
	}
	limit.Set(0)
	if limit.v.Load() != 1 {
		t.Errorf("a rate of 0 is stored as %d, want 1", limit.v.Load())
	}
}

// TestScrubChargesEachEntry reads empty files: each costs entryCharge, so 12 of them at 80 KiB per second take
// more than half a second.
func TestScrubChargesEachEntry(t *testing.T) {
	s, dir := newStore(t)
	for i := range 12 {
		writeFile(t, filepath.Join(dir, dirBlobs, fmt.Sprintf("stray-%02d", i)), "")
	}
	start := time.Now()
	if err := s.Scrub(context.Background(), ScrubOptions{Rate: 80 << 10, Visit: func(Finding) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 500*time.Millisecond {
		t.Errorf("12 entries at 80 KiB/s took %v", took)
	}
}

// TestLimiterCapsCredit lets a limiter fall 10 seconds behind: it still waits for all but one second of a read.
func TestLimiterCapsCredit(t *testing.T) {
	l := &limiter{limit: NewRateLimit(1 << 20)}
	if err := l.wait(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	l.start = l.start.Add(-10 * time.Second)
	start := time.Now()
	if err := l.wait(context.Background(), 3<<19); err != nil {
		t.Fatal(err)
	}
	// 1.5 MiB at 1 MiB per second with one second of credit wait half a second.
	if took := time.Since(start); took < 400*time.Millisecond {
		t.Errorf("a read after a long pause waited %v", took)
	}
}
