// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"net/netip"
	"testing"
	"time"
)

func TestLockout(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	l := NewLockout(func() time.Time { return now })
	a := netip.MustParseAddr("192.0.2.1")
	// Nine failures, then a minute passes: the count starts again.
	for range lockoutFailures - 1 {
		l.Fail(a)
	}
	now = now.Add(lockoutWindow)
	for range lockoutFailures - 1 {
		l.Fail(a)
	}
	if _, locked := l.Locked(a); locked {
		t.Fatal("locked out after failures spread over two minutes")
	}
	l.Fail(netip.MustParseAddr("::ffff:192.0.2.1"))
	left, locked := l.Locked(a)
	if !locked || left != lockoutTime {
		t.Fatalf("after 10 failures in a minute: %s, %v", left, locked)
	}
	now = now.Add(lockoutTime - time.Second)
	if left, locked := l.Locked(a); !locked || left != time.Second {
		t.Errorf("a second before the end: %s, %v", left, locked)
	}
	now = now.Add(time.Second)
	if _, locked := l.Locked(a); locked {
		t.Error("locked out after 5 minutes")
	}
	if _, locked := l.Locked(netip.Addr{}); !locked {
		t.Error("a request without a client address has a try")
	}
	l.Fail(netip.Addr{})
}

// TestLockoutIPv6Prefix checks that the addresses of one IPv6 /64 count together, and another /64 apart.
func TestLockoutIPv6Prefix(t *testing.T) {
	l := NewLockout(nil)
	for i := range lockoutFailures {
		l.Fail(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i)}))
	}
	if _, locked := l.Locked(netip.MustParseAddr("2001:db8::ffff")); !locked {
		t.Error("another address of the /64 is not locked out")
	}
	if _, locked := l.Locked(netip.MustParseAddr("2001:db8:0:1::1")); locked {
		t.Error("an address of another /64 is locked out")
	}
	if _, locked := l.Locked(netip.MustParseAddr("fe80::1%eth0")); locked {
		t.Error("a link-local address with a zone is locked out")
	}
}

// TestLockoutBounded checks that the table holds lockoutEntries addresses at most and drops the one seen longest
// ago.
func TestLockoutBounded(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	l := NewLockout(func() time.Time { return now })
	first := netip.MustParseAddr("100.64.0.0")
	for range lockoutFailures {
		l.Fail(first)
	}
	addr := first
	for range lockoutEntries - 1 {
		now = now.Add(time.Millisecond)
		addr = addr.Next()
		l.Fail(addr)
	}
	if _, locked := l.Locked(first); !locked || len(l.entries) != lockoutEntries {
		t.Fatalf("full table: %d entries", len(l.entries))
	}
	l.Fail(addr.Next())
	if _, locked := l.Locked(first); locked || len(l.entries) != lockoutEntries {
		t.Errorf("the oldest entry stayed; %d entries", len(l.entries))
	}
}
