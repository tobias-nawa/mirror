// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"math"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func TestRetrySeconds(t *testing.T) {
	for d, want := range map[time.Duration]int{
		0:                       1,
		-time.Second:            1,
		1200 * time.Millisecond: 2,
		5 * time.Minute:         300,
		math.MaxInt64:           math.MaxInt32,
	} {
		if got := retrySeconds(d); got != want {
			t.Errorf("%v: %d, want %d", d, got, want)
		}
	}
}

func TestRateLimiter(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := newRateLimiter(2, 4)
	if l.take("a", 4, now) != 0 {
		t.Fatal("the burst is not there")
	}
	if got := l.take("a", 1, now); got != 1 {
		t.Errorf("empty: %d, want 1", got)
	}
	if got := l.take("a", 4, now); got != 2 {
		t.Errorf("four requests at 2/s: %d, want 2", got)
	}
	if l.take("b", 1, now) != 0 {
		t.Error("another key shares the bucket")
	}
	if l.take("a", 1, now.Add(500*time.Millisecond)) != 0 {
		t.Error("no refill after half a second")
	}
	// A clock that goes back refills nothing.
	if l.take("a", 1, now) == 0 {
		t.Error("a clock that goes back refilled the bucket")
	}
}

func TestRateLimiterFullTable(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := newRateLimiter(1, 2)
	for i := range maxBuckets {
		l.m[strconv.Itoa(i)] = &bucket{tokens: 0, last: now}
	}
	if l.take("new", 1, now) == 0 {
		t.Error("a full table let a new key through")
	}
	// Two seconds later every bucket is full again and pruned.
	if l.take("new", 1, now.Add(2*time.Second)) != 0 || len(l.m) != 1 {
		t.Errorf("after the refill: %d buckets", len(l.m))
	}
}

func TestGate(t *testing.T) {
	g := newGate(2)
	if !g.enter("a") || !g.enter("a") || g.enter("a") || !g.enter("b") {
		t.Fatal("the gate does not count per key")
	}
	g.leave("a")
	if !g.enter("a") {
		t.Error("leave did not free a place")
	}
	g.leave("a")
	g.leave("a")
	g.leave("b")
	if len(g.m) != 0 {
		t.Errorf("entries left: %v", g.m)
	}
}

func TestLockKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":           "192.0.2.7/32",
		"::ffff:192.0.2.7":    "192.0.2.7/32",
		"2001:db8:1:2:3::4":   "2001:db8:1:2::/64",
		"fe80::1%eth0":        "fe80::/64",
		"2001:db8:1:2:ffff::": "2001:db8:1:2::/64",
	} {
		if got := lockKey(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if lockKey(netip.Addr{}).IsValid() {
		t.Error("no address has a key")
	}
}

func TestLockoutWindow(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := newLockout()
	a := netip.MustParseAddr("192.0.2.1")
	for i := range failLimit - 1 {
		l.fail(a, now.Add(time.Duration(i)*time.Second))
	}
	if l.locked(a, now) != 0 {
		t.Fatal("locked before 10 failures")
	}
	// The window of a minute ended: the count starts again.
	l.fail(a, now.Add(failWindow))
	if l.locked(a, now.Add(failWindow)) != 0 {
		t.Fatal("failures of an old window counted")
	}
	for range failLimit - 1 {
		l.fail(a, now.Add(failWindow))
	}
	if got := l.locked(a, now.Add(failWindow)); got != 300 {
		t.Errorf("locked for %d s, want 300", got)
	}
	if l.locked(a, now.Add(failWindow+lockTime)) != 0 {
		t.Error("still locked after 5 minutes")
	}
	if l.locked(netip.MustParseAddr("192.0.2.2"), now) != 0 {
		t.Error("another address is locked")
	}
}

// TestLockoutTable keeps at most 10,000 addresses and drops the one that failed longest ago.
func TestLockoutTable(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := newLockout()
	first := netip.MustParseAddr("198.18.0.0")
	for range failLimit {
		l.fail(first, now)
	}
	addr := first
	for range maxLockEntries - 1 {
		addr = addr.Next()
		l.fail(addr, now)
	}
	// The first address failed again, so the second is now the oldest.
	l.fail(first, now)
	l.fail(addr.Next(), now)
	if l.order.Len() != maxLockEntries || len(l.m) != maxLockEntries {
		t.Fatalf("%d entries", l.order.Len())
	}
	if _, ok := l.m[lockKey(first.Next())]; ok {
		t.Error("the oldest entry was kept")
	}
	if l.locked(first, now) == 0 {
		t.Error("the locked address was dropped")
	}
}
