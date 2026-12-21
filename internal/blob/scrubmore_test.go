// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var errStopVisit = errors.New("stop")

// scrubWith runs a pass with visit and a rate that never waits.
func scrubWith(s *Store, ctx context.Context, visit func(Finding) error) error {
	return s.Scrub(ctx, ScrubOptions{Rate: 1 << 40, Visit: visit})
}

func TestScrubVisitStops(t *testing.T) {
	cases := []struct {
		name  string
		plant func(t *testing.T, dir string)
	}{
		{"stray file in the area", func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, dirBlobs, "zz"), "x")
		}},
		{"stray folder with a long name", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, dirBlobs, "abc"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"stray file in a shard", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, dirBlobs, "ab"), 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, dirBlobs, "ab", "not-a-digest"), "x")
		}},
		{"a blob", func(t *testing.T, _ string) {}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, dir := newStore(t)
			mustWrite(t, s, []byte("content"))
			tc.plant(t, dir)
			err := scrubWith(s, context.Background(), func(Finding) error { return errStopVisit })
			if !errors.Is(err, errStopVisit) {
				t.Fatalf("Scrub: %v", err)
			}
		})
	}
}

// TestScrubChangesDuringPass removes a blob and a shard folder that the pass listed, and cancels the pass: each is
// skipped or ends the pass with the reason.
func TestScrubChangesDuringPass(t *testing.T) {
	s, dir := newStore(t)
	// Two blobs in one shard and one in another, found by content.
	var same []Digest
	var other Digest
	for i := 0; len(same) < 2 || other.IsZero(); i++ {
		d := sum([]byte{byte(i), byte(i >> 8)})
		switch {
		case d.String()[:2] == "00" && len(same) < 2:
			same = append(same, mustWrite(t, s, []byte{byte(i), byte(i >> 8)}))
		case d.String()[:2] == "ff" && other.IsZero():
			other = mustWrite(t, s, []byte{byte(i), byte(i >> 8)})
		}
	}
	var seen []Finding
	err := scrubWith(s, context.Background(), func(f Finding) error {
		seen = append(seen, f)
		if len(seen) == 1 {
			// The second blob of the shard goes, and the other shard as a whole.
			return errors.Join(s.Remove(same[1]), os.RemoveAll(filepath.Join(dir, dirBlobs, "ff")))
		}
		return nil
	})
	if err == nil || len(seen) != 1 {
		t.Fatalf("Scrub: %d findings, %v; want an error for the removed shard", len(seen), err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	mustWrite(t, s, []byte("another"))
	err = scrubWith(s, ctx, func(Finding) error {
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Scrub: %v", err)
	}
}

func TestMismatchMoveErrText(t *testing.T) {
	e := &MismatchError{Area: AreaBlobs, Want: sum([]byte("a")), Found: sum([]byte("b")), MoveErr: errDropped}
	if got := e.Error(); got == "" || !errors.Is(e, ErrMismatch) || !strings.Contains(got, "move to quarantine failed") {
		t.Fatalf("text: %s", got)
	}
}
