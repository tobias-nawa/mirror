// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
