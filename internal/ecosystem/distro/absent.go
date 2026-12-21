// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"sync"
	"time"
)

// Absent remembers, for a while, the keys of things the upstream does not have, such as a folder without
// repository metadata, so that a request does not ask for them again. A key counts as absent after its second miss
// within the lifetime, so one failed answer of an upstream does not hide a repository. A key that was present once
// never counts as absent. Each map holds at most max keys; a full map is cleared before a new key.
type Absent struct {
	mu      sync.Mutex
	misses  map[string]absentEntry
	present map[string]bool
	ttl     time.Duration
	max     int
}

type absentEntry struct {
	count int
	until time.Time
}

// NewAbsent returns an empty set whose misses expire after ttl.
func NewAbsent(ttl time.Duration, max int) *Absent {
	return &Absent{misses: map[string]absentEntry{}, present: map[string]bool{}, ttl: ttl, max: max}
}

// Miss records that the upstream does not have key now.
func (a *Absent) Miss(key string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.present[key] {
		return
	}
	e, ok := a.misses[key]
	if !ok || !now.Before(e.until) {
		e = absentEntry{}
		if !ok && len(a.misses) >= a.max {
			clear(a.misses)
		}
	}
	a.misses[key] = absentEntry{count: e.count + 1, until: now.Add(a.ttl)}
}

// Present records that the upstream has key; it never counts as absent after that.
func (a *Absent) Present(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.misses, key)
	if !a.present[key] && len(a.present) >= a.max {
		clear(a.present)
	}
	a.present[key] = true
}

// Has reports whether key missed twice and the last miss is less than the lifetime ago.
func (a *Absent) Has(key string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.misses[key]
	if ok && !now.Before(e.until) {
		delete(a.misses, key)
		return false
	}
	return ok && e.count >= 2
}
