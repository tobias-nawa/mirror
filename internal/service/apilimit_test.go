// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"math"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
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
// TestLockoutTable: a full table drops an address that is not locked first, so a flood of single failures from
// many addresses does not free a locked one; it drops a lock only when it has ended or every entry is locked.
func TestLockoutTable(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := newLockout()
	first := netip.MustParseAddr("198.18.0.0")
	for range failLimit {
		l.fail(first, now)
	}
	addr := first
	for range 2 * maxLockEntries {
		addr = addr.Next()
		l.fail(addr, now)
	}
	if len(l.m) != maxLockEntries || l.open.Len()+l.held.Len() != maxLockEntries {
		t.Fatalf("%d entries", len(l.m))
	}
	if l.locked(first, now) == 0 {
		t.Fatal("a flood of single failures freed the locked address")
	}
	if _, ok := l.m[lockKey(first.Next())]; ok {
		t.Error("the oldest open entry was kept")
	}
	// The last address of the flood is the newest open entry and stays.
	if _, ok := l.m[lockKey(addr)]; !ok {
		t.Error("the newest open entry was dropped")
	}
	// A lock that has ended goes before an open address.
	later := now.Add(lockTime)
	l.fail(addr.Next(), later)
	if _, ok := l.m[lockKey(first)]; ok {
		t.Error("the ended lock was kept")
	}
}

// TestLockoutAllLocked: when every entry is locked, the lock that ends first is dropped.
func TestLockoutAllLocked(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := newLockout()
	addr := netip.MustParseAddr("198.18.0.0")
	first := addr
	for i := range maxLockEntries + 1 {
		at := now.Add(time.Duration(i) * time.Microsecond)
		for range failLimit {
			l.fail(addr, at)
		}
		addr = addr.Next()
	}
	if len(l.m) != maxLockEntries || l.open.Len() != 0 {
		t.Fatalf("%d entries, %d open", len(l.m), l.open.Len())
	}
	if _, ok := l.m[lockKey(first)]; ok {
		t.Error("the lock that ends first was kept")
	}
	if l.locked(first.Next(), now) == 0 {
		t.Error("the second lock was dropped")
	}
}

func TestChargeAndCursor(t *testing.T) {
	x := newAPITest(t, true, func(o *APIOptions) { o.Settings.API.RateLimit = 1 })
	ctx := addrCtx("192.0.2.1")
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "check", Port: auth.AdminPort,
		Scopes: []auth.Scope{auth.PackagesRead}})
	who, err := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok))
	if err != nil {
		t.Fatal(err)
	}
	if err := x.api.Charge(who, 0); err != nil {
		t.Errorf("no charge: %v", err)
	}
	if err := x.api.Charge(who, 4); err != nil {
		t.Errorf("the burst: %v", err)
	}
	if err := x.api.Charge(who, 1); codeOf(err) != ProblemRateLimited {
		t.Errorf("over the burst: %v", err)
	}
	q, err := ParseQuery("", "limit", "cursor")
	if err != nil {
		t.Fatal(err)
	}
	p, err := q.Page(MaxPageSize, "b")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := p.Position(); ok {
		t.Error("a first page has a position")
	}
	q, _ = ParseQuery("cursor="+p.Cursor("k", "i"), "limit", "cursor")
	next, err := q.Page(MaxPageSize, "b")
	if key, id, ok := next.Position(); err != nil || !ok || key != "k" || id != "i" {
		t.Errorf("Position = %q %q %v, %v", key, id, ok, err)
	}
}

// TestEnterDownload: 2 downloads of quarantined files run at once on a node; a third is rate-limited until one
// leaves, and leaving twice frees one place only.
func TestEnterDownload(t *testing.T) {
	x := newAPITest(t, true, nil)
	first, err := x.api.EnterDownload()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.api.EnterDownload(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.api.EnterDownload(); codeOf(err) != ProblemRateLimited || AsProblem(err).RetryAfter <= 0 {
		t.Errorf("a third download: %v", err)
	}
	first()
	first()
	if _, err := x.api.EnterDownload(); err != nil {
		t.Errorf("after one left: %v", err)
	}
	if _, err := x.api.EnterDownload(); codeOf(err) != ProblemRateLimited {
		t.Errorf("a leave counted twice: %v", err)
	}
}
