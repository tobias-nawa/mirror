// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"net/netip"
	"sync"
	"time"
)

// The lockout of client addresses whose credential fails (docs/concepts/08-api.md, "Limits"): 10 failures in a
// minute lock the address out for 5 minutes, and the table holds 10,000 addresses at most, dropping the oldest.
const (
	lockoutFailures = 10
	lockoutWindow   = time.Minute
	lockoutTime     = 5 * time.Minute
	lockoutEntries  = 10000
	// lockoutIPv6Bits is the prefix an IPv6 address counts by: one host can use every address of its /64.
	lockoutIPv6Bits = 64
)

// Lockout counts, per client address, the requests whose credential failed: a wrong password, a login during its
// wait, or a wrong, unknown, expired, or revoked token. A request without a credential, a refused scope, and a 404
// do not count, so a client that probes routes cannot lock out an address it shares with others. It is node state
// in memory: each node keeps its own table. One Lockout serves every port of the node. It is safe for concurrent
// use.
type Lockout struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[netip.Prefix]*lockEntry
}

type lockEntry struct {
	// start is the beginning of the minute that fails counts in.
	start time.Time
	fails int
	// until is the end of the lockout; zero while the address is not locked out.
	until time.Time
	seen  time.Time
}

// NewLockout returns an empty table on the clock now; nil means time.Now.
func NewLockout(now func() time.Time) *Lockout {
	if now == nil {
		now = time.Now
	}
	return &Lockout{now: now, entries: map[netip.Prefix]*lockEntry{}}
}

// lockKey is the address an entry counts by: an IPv4 address, or the /64 prefix of an IPv6 address.
func lockKey(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap().WithZone("")
	bits := addr.BitLen()
	if addr.Is6() {
		bits = lockoutIPv6Bits
	}
	p, _ := addr.Prefix(bits)
	return p
}

// Locked returns how long addr stays locked out, and whether it is. An invalid address is locked out: a request
// without a known client cannot be counted, so it gets no try.
func (l *Lockout) Locked(addr netip.Addr) (time.Duration, bool) {
	if !addr.IsValid() {
		return lockoutTime, true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[lockKey(addr)]
	if e == nil {
		return 0, false
	}
	if left := e.until.Sub(l.now()); left > 0 {
		return left, true
	}
	return 0, false
}

// Fail counts a request from addr whose credential failed.
func (l *Lockout) Fail(addr netip.Addr) {
	if !addr.IsValid() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	k := lockKey(addr)
	e := l.entries[k]
	if e == nil {
		if len(l.entries) >= lockoutEntries {
			l.dropOldest()
		}
		e = &lockEntry{start: now}
		l.entries[k] = e
	}
	e.seen = now
	if now.Sub(e.start) >= lockoutWindow || now.Before(e.start) {
		e.start, e.fails = now, 0
	}
	e.fails++
	if e.fails >= lockoutFailures {
		e.until = now.Add(lockoutTime)
		e.start, e.fails = now, 0
	}
}

// dropOldest removes the entry seen longest ago.
func (l *Lockout) dropOldest() {
	var oldest netip.Prefix
	var at time.Time
	found := false
	for k, e := range l.entries {
		if !found || e.seen.Before(at) {
			oldest, at, found = k, e.seen, true
		}
	}
	delete(l.entries, oldest)
}
