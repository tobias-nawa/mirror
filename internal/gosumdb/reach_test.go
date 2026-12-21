// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gosumdb

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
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
	t.Parallel()
	tests := []struct {
		name  string
		steps []step
	}{
		{"three failures over 5 minutes raise once", []step{{0, false, false}, {2, false, false},
			{5, false, true}, {6, false, false}}},
		{"two failures are too few", []step{{0, false, false}, {6, false, false}}},
		{"a failure after hours of silence starts a new run", []step{{0, false, false}, {180, false, false},
			{181, false, false}}},
		{"a gap longer than the window starts a new run", []step{{0, false, false}, {1, false, false},
			{6.5, false, false}, {8, false, false}, {11.5, false, true}}},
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
	t.Parallel()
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

// cancelingDoer ends the context of the lookup once the database answered, as a caller that gives up mid-lookup.
type cancelingDoer struct {
	d      Doer
	cancel context.CancelFunc
}

func (c cancelingDoer) Do(req *http.Request) (*http.Response, error) {
	resp, err := c.d.Do(req)
	c.cancel()
	return resp, err
}

// TestCanceledLookupDoesNotCount checks that lookups whose context ended while the database answers 503 neither
// count toward the alert nor start a run.
func TestCanceledLookupDoesNotCount(t *testing.T) {
	t.Parallel()
	s := newSetup(t)
	s.f.set(func(f *fakeDB) { f.status = 503 })
	d := s.reader(t, newStore(t), s.f)
	now := t0
	d.now = func() time.Time { return now }
	for _, m := range []float64{0, 3, 6, 9} {
		now = at(m)
		ctx, cancel := context.WithCancel(t.Context())
		d.client = cancelingDoer{d: s.f.srv.Client(), cancel: cancel}
		if _, err := d.Lookup(ctx, "example.com/other", ver); !errors.Is(err, context.Canceled) {
			t.Fatalf("Lookup = %v, want context.Canceled", err)
		}
	}
	if got := alertLines(s.logs.String()); len(got) != 0 {
		t.Fatalf("alert lines %q after canceled lookups, want none", got)
	}
	d.reach.mu.Lock()
	fails := d.reach.fails
	d.reach.mu.Unlock()
	if fails != 0 {
		t.Errorf("%d failures counted, want 0", fails)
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

// TestAlertHook checks that with Options.Alert the raise and the clear go to the hook and write no line here.
func TestAlertHook(t *testing.T) {
	t.Parallel()
	s := newSetup(t)
	d := s.reader(t, newStore(t), s.f)
	var got []string
	d.alert = func(kind string, raised bool) { got = append(got, kind+" "+strconv.FormatBool(raised)) }
	now := t0
	d.now = func() time.Time { return now }
	s.f.set(func(f *fakeDB) { f.status = 503 })
	for _, m := range []float64{1, 3, 6} {
		now = at(m)
		_, _ = d.Lookup(t.Context(), "example.com/other", ver)
	}
	s.f.set(func(f *fakeDB) { f.status = 0 })
	for _, m := range []float64{7, 12} {
		now = at(m)
		_, _ = d.Lookup(t.Context(), "example.com/other", ver)
	}
	want := []string{AlertUnavailable + " true", AlertUnavailable + " false"}
	if !slices.Equal(got, want) || len(alertLines(s.logs.String())) != 0 {
		t.Errorf("hook calls %q, want %q; log:\n%s", got, want, s.logs)
	}
}
