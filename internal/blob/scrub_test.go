// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// scrubAll runs one pass with a high rate and returns every finding.
func scrubAll(t *testing.T, s *Store) []Finding {
	t.Helper()
	var out []Finding
	err := s.Scrub(context.Background(), ScrubOptions{Rate: 1 << 30, Visit: func(f Finding) error {
		out = append(out, f)
		return nil
	}})
	if err != nil {
		t.Fatalf("Scrub: %v", err)
	}
	return out
}

func TestScrub(t *testing.T) {
	s, dir := newStore(t)
	good := mustWrite(t, s, []byte("good"))
	bad := mustWrite(t, s, []byte("bad"))
	q := mustWrite(t, s, []byte("quarantined"))
	if _, err := s.Quarantine(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	writeFile(t, diskPath(dir, AreaBlobs, bad), "bit rot")
	strays := plantStrays(t, dir, good)

	got := map[string]Finding{}
	for _, f := range scrubAll(t, s) {
		key := f.Area.String() + " " + f.Digest.String() + f.Stray
		got[key] = f
	}
	if f := got["blobs "+good.String()]; !f.OK() || f.Size != 4 {
		t.Errorf("good blob: %+v", f)
	}
	if f := got["blobs "+bad.String()]; f.OK() || !f.Quarantined || f.Found != sum([]byte("bit rot")) {
		t.Errorf("bad blob: %+v", f)
	}
	if f := got["quarantine "+q.String()]; !f.OK() {
		t.Errorf("quarantined file: %+v", f)
	}
	for _, stray := range strays {
		if f, ok := got["blobs "+stray]; !ok || f.OK() {
			t.Errorf("stray %s: %+v, %v", stray, f, ok)
		}
	}
	if _, err := os.Stat(diskPath(dir, AreaQuarantine, sum([]byte("bit rot")))); err != nil {
		t.Errorf("damaged blob not in quarantine: %v", err)
	}
}

// plantStrays puts entries under blobs/ that the layout does not define and returns their names.
func plantStrays(t *testing.T, dir string, good Digest) []string {
	t.Helper()
	writeFile(t, filepath.Join(dir, dirBlobs, "stray"), "x")
	writeFile(t, filepath.Join(dir, dirBlobs, "ab"), "x")
	if err := os.Mkdir(filepath.Join(dir, dirBlobs, "zz"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, filepath.Dir(diskPath("", AreaBlobs, good)), "not-a-digest"), "x")
	wrongShard := sum([]byte("wrong shard"))
	other := "00"
	if wrongShard.String()[:2] == other {
		other = "01"
	}
	if err := os.MkdirAll(filepath.Join(dir, dirBlobs, other), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, dirBlobs, other, wrongShard.String()), "wrong shard")
	return []string{"stray", "ab", "zz", filepath.Join(good.String()[:2], "not-a-digest"), filepath.Join(other, wrongShard.String())}
}

func TestScrubRate(t *testing.T) {
	s, _ := newStore(t)
	mustWrite(t, s, bytes.Repeat([]byte("r"), 50<<10))
	start := time.Now()
	// 50 KiB at 100 KiB per second take half a second.
	err := s.Scrub(context.Background(), ScrubOptions{Rate: 100 << 10, Visit: func(Finding) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 400*time.Millisecond {
		t.Fatalf("scrub of 50 KiB at 100 KiB/s took %v", elapsed)
	}
}

func TestScrubStops(t *testing.T) {
	s, _ := newStore(t)
	mustWrite(t, s, bytes.Repeat([]byte("a"), 1<<20))
	mustWrite(t, s, []byte("b"))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := s.Scrub(ctx, ScrubOptions{Rate: 1 << 20, Visit: func(Finding) error { return nil }})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Scrub: %v, want context.DeadlineExceeded", err)
	}

	errStop := errors.New("stop")
	calls := 0
	err = s.Scrub(context.Background(), ScrubOptions{Rate: 1 << 30, Visit: func(Finding) error {
		calls++
		return errStop
	}})
	if !errors.Is(err, errStop) || calls != 1 {
		t.Fatalf("Scrub: %v after %d calls, want errStop after 1", err, calls)
	}
}

func TestScrubOptions(t *testing.T) {
	s, _ := newStore(t)
	visit := func(Finding) error { return nil }
	for name, opts := range map[string]ScrubOptions{"rate zero": {Visit: visit}, "no visit": {Rate: 1}} {
		if err := s.Scrub(context.Background(), opts); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
