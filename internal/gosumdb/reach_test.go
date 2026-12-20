// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gosumdb

import (
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

// step is one lookup at a minute after t0: whether it reached the database, and whether it raises or clears.
type step struct {
	minute  float64
	reached bool
	want    bool
}

func at(minute float64) time.Time { return t0.Add(time.Duration(minute * float64(time.Minute))) }

func TestReach(t *testing.T) {
	tests := []struct {
		name  string
		steps []step
	}{
		{"three failures over 5 minutes raise once", []step{{0, false, false}, {2, false, false},
			{5, false, true}, {6, false, false}}},
		{"two failures are too few", []step{{0, false, false}, {6, false, false}}},
		{"three failures within 5 minutes are too short", []step{{0, false, false}, {1, false, false},
			{4.9, false, false}}},
		{"a lookup that reached it starts a new run", []step{{0, false, false}, {1, false, false},
			{2, true, false}, {3, false, false}, {4, false, false}, {7, false, false}, {8, false, true}}},
		{"5 minutes of reached lookups clear", []step{{0, false, false}, {1, false, false}, {5, false, true},
			{6, true, false}, {10, true, false}, {11, true, true}, {12, true, false}}},
		{"a failure restarts the clear window", []step{{0, false, false}, {1, false, false}, {5, false, true},
			{6, true, false}, {10, false, false}, {11, true, false}, {15, true, false}, {16, true, true}}},
		{"a failure after a clear needs a new run", []step{{0, false, false}, {1, false, false},
			{5, false, true}, {6, true, false}, {11, true, true}, {12, false, false}, {13, false, false},
			{17, false, true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r reach
			for _, s := range tt.steps {
				var got bool
				if s.reached {
					got = r.reached(at(s.minute))
				} else {
					got = r.failed(at(s.minute))
				}
				if got != s.want {
					t.Errorf("minute %v, reached %v: %v, want %v", s.minute, s.reached, got, s.want)
				}
			}
		})
	}
}

// TestLookupRaisesUnavailable checks the alert through Lookup: unreachable lookups raise it once at level WARN, a
// lookup answered from the stored answers changes nothing, and answered lookups clear it.
func TestLookupRaisesUnavailable(t *testing.T) {
	s := newSetup(t)
	s.f.add(mod, ver, "demo")
	d := s.reader(t, newStore(t), s.f)
	now := t0
	d.now = func() time.Time { return now }
	if _, err := d.Lookup(t.Context(), mod, ver); err != nil {
		t.Fatal(err)
	}
	s.f.set(func(f *fakeDB) { f.status = 503 })
	for _, m := range []float64{1, 3, 6} {
		now = at(m)
		// A stored answer needs no request, so it neither breaks the run nor counts in it.
		if _, err := d.Lookup(t.Context(), mod, ver); err != nil {
			t.Fatalf("stored answer: %v", err)
		}
		if _, err := d.Lookup(t.Context(), "example.com/other", ver); err == nil {
			t.Fatal("a lookup succeeded while the database answers 503")
		}
	}
	if got := alertLines(s.logs.String()); len(got) != 1 || !strings.Contains(got[0], "level=WARN") ||
		!strings.Contains(got[0], "alert: ") {
		t.Fatalf("alert lines %q, want one raise at level WARN", got)
	}
	s.f.set(func(f *fakeDB) { f.status = 0 })
	for _, m := range []float64{7, 12} {
		now = at(m)
		if _, err := d.Lookup(t.Context(), "example.com/other", ver); err == nil {
			t.Fatal("a lookup of a module the database does not have succeeded")
		}
	}
	if got := alertLines(s.logs.String()); len(got) != 2 || !strings.Contains(got[1], "alert cleared: ") {
		t.Fatalf("alert lines %q, want a raise and a clear", got)
	}
}

func alertLines(logs string) []string {
	var out []string
	for line := range strings.Lines(logs) {
		if strings.Contains(line, " alert="+AlertUnavailable) {
			out = append(out, line)
		}
	}
	return out
}
