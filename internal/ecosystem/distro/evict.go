// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"maps"
	"slices"
)

// fit makes room for a new value of weight w that scope built, and reports whether it fits. It evicts nothing when
// the room cannot be made.
//
// Each scope that holds values, the new one counted, has a fair share: the bound divided by their number. A scope
// that stays within its share with the new value evicts values unused for MinIdle of any scope, the least recently
// used first, and then the least recently used values of the scope furthest over its share, however recently they
// were used. A scope that goes over its share evicts only its own values unused for MinIdle. So one mirror that
// keeps many lists in use cannot refuse the lists of another mirror. The caller holds c.mu.
func (c *Cache[V]) fit(keep, scope string, w int64) bool {
	if c.weight+w <= c.opts.MaxWeight {
		return true
	}
	holders := len(c.held)
	if c.held[scope] == 0 {
		holders++
	}
	p := &plan[V]{c: c, held: maps.Clone(c.held), need: c.weight + w - c.opts.MaxWeight,
		share: c.opts.MaxWeight / int64(holders)}
	for k, e := range c.entries {
		if k != keep && e.finished {
			p.order = append(p.order, e)
		}
	}
	slices.SortFunc(p.order, func(a, b *cacheEntry[V]) int { return a.used.Compare(b.used) })
	idle := c.opts.Now().Add(-c.opts.MinIdle)
	under := c.held[scope]+w <= p.share
	p.take(func(e *cacheEntry[V]) bool { return !e.used.After(idle) && (under || e.scope == scope) })
	// A scope over its share holds values that may go, since held counts only the values in order.
	for over := p.furthestOver(); under && p.need > 0 && over != ""; over = p.furthestOver() {
		p.takeOne(func(e *cacheEntry[V]) bool { return e.scope == over })
	}
	if p.need > 0 {
		return false
	}
	for _, e := range p.gone {
		c.weight -= e.weight
		if c.held[e.scope] -= e.weight; c.held[e.scope] == 0 {
			delete(c.held, e.scope)
		}
		delete(c.entries, e.key)
	}
	return true
}

// plan is the eviction that fit works out before it changes anything.
type plan[V any] struct {
	c     *Cache[V]
	held  map[string]int64
	need  int64
	share int64
	order []*cacheEntry[V] // the values that may go, least recently used first
	gone  []*cacheEntry[V]
}

// take evicts the values that ok accepts, in order, until the room is made.
func (p *plan[V]) take(ok func(*cacheEntry[V]) bool) {
	for p.need > 0 && p.takeOne(ok) {
	}
}

// takeOne evicts the first value that ok accepts, and reports whether there was one.
func (p *plan[V]) takeOne(ok func(*cacheEntry[V]) bool) bool {
	for i, e := range p.order {
		if ok(e) {
			p.order = slices.Delete(p.order, i, i+1)
			p.gone = append(p.gone, e)
			p.need -= e.weight
			p.held[e.scope] -= e.weight
			return true
		}
	}
	return false
}

// furthestOver returns the scope that holds the most over its share, or "" when none is over it.
func (p *plan[V]) furthestOver() string {
	best, most := "", int64(0)
	for s, w := range p.held {
		if over := w - p.share; over > most {
			best, most = s, over
		}
	}
	return best
}
