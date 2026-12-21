// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"container/list"
	"math"
	"net/netip"
	"sync"
	"time"
)

// The fixed limits of the API (docs/concepts/08-api.md, "Limits"; docs/concepts/12-alerts-and-metrics.md, "The
// status endpoint").
const (
	// burstFactor: the burst of a token is five times api.rate_limit.
	burstFactor = 5
	// failLimit failed credentials of one client address within failWindow lock the address for lockTime.
	failLimit  = 10
	failWindow = time.Minute
	lockTime   = 5 * time.Minute
	// maxLockEntries bounds the table of client addresses; when it is full, an address that is not locked is
	// dropped first.
	maxLockEntries = 10000
	// statusPerMinute and statusAtOnce are the extra limits of getStatus per token.
	statusPerMinute = 12
	statusAtOnce    = 2
	// maxBuckets bounds the token buckets of a node. Only tokens that passed the credential check get a bucket,
	// so the number of tokens in the database bounds it already; the cap keeps memory bounded if that changes.
	maxBuckets = 100000
)

// retrySeconds rounds d up to whole seconds, at least 1: Retry-After counts seconds (RFC 9110, section 10.2.3).
func retrySeconds(d time.Duration) int {
	s := math.Ceil(d.Seconds())
	if s < 1 {
		return 1
	}
	if s > math.MaxInt32 {
		return math.MaxInt32
	}
	return int(s)
}

// bucket is a token bucket: tokens refill at the rate of its limiter up to the burst.
type bucket struct {
	tokens float64
	last   time.Time
}

// rateLimiter keeps one bucket per key. It is node state: each node counts on its own.
type rateLimiter struct {
	mu    sync.Mutex
	rate  float64 // per second
	burst float64
	m     map[string]*bucket
}

func newRateLimiter(perSecond float64, burst int) *rateLimiter {
	return &rateLimiter{rate: perSecond, burst: float64(burst), m: map[string]*bucket{}}
}

// take takes n requests from the bucket of key at now. It returns 0, or the seconds until n requests are there.
func (l *rateLimiter) take(key string, n int, now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.m[key]
	if !ok {
		if len(l.m) >= maxBuckets {
			l.prune(now)
		}
		if len(l.m) >= maxBuckets {
			// Fail closed: no request goes past the limit because the table is full.
			return 1
		}
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
		b.last = now
	}
	need := float64(n)
	if b.tokens >= need {
		b.tokens -= need
		return 0
	}
	return retrySeconds(time.Duration((need - b.tokens) / l.rate * float64(time.Second)))
}

// setRate changes the rate and the burst. A bucket keeps its tokens up to the new burst.
func (l *rateLimiter) setRate(perSecond float64, burst int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rate, l.burst = perSecond, float64(burst)
	for _, b := range l.m {
		b.tokens = math.Min(b.tokens, l.burst)
	}
}

// prune drops the buckets that are full again: they hold nothing a new bucket would not.
func (l *rateLimiter) prune(now time.Time) {
	for k, b := range l.m {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.m, k)
		}
	}
}

// gate counts the requests of a key that run at the same time.
type gate struct {
	mu   sync.Mutex
	most int
	m    map[string]int
}

func newGate(most int) *gate { return &gate{most: most, m: map[string]int{}} }

// enter returns false when most requests of key run already; otherwise the caller must call leave.
func (g *gate) enter(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m[key] >= g.most {
		return false
	}
	g.m[key]++
	return true
}

func (g *gate) leave(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m[key] <= 1 {
		delete(g.m, key)
		return
	}
	g.m[key]--
}

// lockKey is the address that the lockout counts: an IPv4 address, or the /64 prefix of an IPv6 address, because
// one host can use every address of its prefix (docs/concepts/08-api.md, "Limits").
func lockKey(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	bits := 32
	if addr.Is6() {
		bits = 64
	}
	p, _ := addr.Prefix(bits)
	return p
}

type lockEntry struct {
	in          *list.List // the list of the lockout that holds the entry
	key         netip.Prefix
	windowStart time.Time
	fails       int
	lockedUntil time.Time
}

// lockout counts failed credentials per client address, at most maxLockEntries addresses. When the table is full,
// a new address drops an address that is not locked before a locked one, so a flood of single failures from many
// addresses cannot free a locked address early.
type lockout struct {
	mu sync.Mutex
	// open holds the addresses that are not locked, held the locked ones; each list has the oldest first. A lock
	// lasts lockTime from its last failure, so the front of held is the first lock to end.
	open, held *list.List // of *lockEntry
	m          map[netip.Prefix]*list.Element
}

func newLockout() *lockout {
	return &lockout{open: list.New(), held: list.New(), m: map[netip.Prefix]*list.Element{}}
}

// locked returns the seconds the address stays locked at now, or 0.
func (l *lockout) locked(addr netip.Addr, now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	el, ok := l.m[lockKey(addr)]
	if !ok {
		return 0
	}
	e := el.Value.(*lockEntry)
	if now.Before(e.lockedUntil) {
		return retrySeconds(e.lockedUntil.Sub(now))
	}
	return 0
}

// fail counts one failed credential of addr at now.
func (l *lockout) fail(addr netip.Addr, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := lockKey(addr)
	e := &lockEntry{key: key, windowStart: now}
	if el, ok := l.m[key]; ok {
		e = el.Value.(*lockEntry)
		e.in.Remove(el)
	} else if len(l.m) >= maxLockEntries {
		l.evict(now)
	}
	if now.Sub(e.windowStart) >= failWindow {
		e.windowStart, e.fails = now, 0
	}
	e.fails++
	if e.fails >= failLimit {
		e.lockedUntil = now.Add(lockTime)
	}
	// A failure makes the entry the newest of its list, so a full table drops the address that failed longest ago.
	e.in = l.open
	if now.Before(e.lockedUntil) {
		e.in = l.held
	}
	l.m[key] = e.in.PushBack(e)
}

// evict drops one entry: a lock that has ended, else the oldest address that is not locked, else the lock that
// ends first.
func (l *lockout) evict(now time.Time) {
	from := l.open
	front := l.held.Front()
	if l.open.Len() == 0 || front != nil && !now.Before(front.Value.(*lockEntry).lockedUntil) {
		from = l.held
	}
	oldest := from.Front()
	delete(l.m, oldest.Value.(*lockEntry).key)
	from.Remove(oldest)
}

// auditThrottle bounds the login.fail entries of the requests that the metrics port refuses while their client is
// locked out: one entry per client key and minute, which carries the number of the refusals it stands for. A failed
// credential itself always writes its entry; the lockout bounds those to failLimit a minute.
type auditThrottle struct {
	mu sync.Mutex
	m  map[netip.Prefix]*throttleEntry
}

type throttleEntry struct {
	// addr is the address of the last refusal, which the entry of a sweep names.
	addr    netip.Addr
	last    time.Time
	skipped int
}

// pendingRefusals are refusals of one client that no entry carries yet.
type pendingRefusals struct {
	addr  netip.Addr
	count int
}

func newAuditThrottle() *auditThrottle { return &auditThrottle{m: map[netip.Prefix]*throttleEntry{}} }

// take reports whether a refusal of addr at now writes its entry, and how many refusals since the last entry did
// not; those count in the entry that take allows.
func (t *auditThrottle) take(addr netip.Addr, now time.Time) (bool, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := lockKey(addr)
	e, ok := t.m[key]
	if !ok {
		if len(t.m) >= maxLockEntries {
			t.prune(now)
		}
		if len(t.m) >= maxLockEntries {
			// The table holds the most recent clients of a flood; a new one writes and is not tracked.
			return true, 0
		}
		e = &throttleEntry{}
		t.m[key] = e
	}
	e.addr = addr
	if !e.last.IsZero() && now.Sub(e.last) < failWindow {
		e.skipped++
		return false, 0
	}
	skipped := e.skipped
	e.last, e.skipped = now, 0
	return true, skipped
}

// due returns the refusals of each client whose last entry is a minute old or older and that no entry carries, and
// counts them as written. It drops the clients without such refusals whose last entry is older than a lock.
func (t *auditThrottle) due(now time.Time) []pendingRefusals {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []pendingRefusals
	for k, e := range t.m {
		switch {
		case e.skipped > 0 && now.Sub(e.last) >= failWindow:
			out = append(out, pendingRefusals{addr: e.addr, count: e.skipped})
			e.last, e.skipped = now, 0
		case e.skipped == 0 && now.Sub(e.last) >= lockTime:
			delete(t.m, k)
		}
	}
	return out
}

// prune drops the clients whose last entry is older than a lock: their next refusal writes an entry anyway. A
// sweep writes the count of their refusals a minute after their last entry, so prune rarely drops one; when it
// does, at most the refusals of one minute of a flood go uncounted.
func (t *auditThrottle) prune(now time.Time) {
	for k, e := range t.m {
		if now.Sub(e.last) >= lockTime {
			delete(t.m, k)
		}
	}
}
