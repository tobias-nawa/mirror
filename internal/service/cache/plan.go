// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cache

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// The reasons of an eviction. The first four are the label values of mirror_cache_evicted_bytes
// (docs/concepts/12-alerts-and-metrics.md); the others name a use that ends with its mirror.
const (
	ReasonUnused        = "unused"
	ReasonFreeDisk      = "free-disk"
	ReasonMaxSize       = "max-size"
	ReasonMirrorMaxSize = "mirror-max-size"
	ReasonMirrorOff     = "mirror-off"
	ReasonMirrorRemoved = "mirror-removed"
	ReasonNoUse         = "no-use"
)

// MirrorLimits are the cache settings of one mirror in force: its cache.mode, cache.max_size (0: none of its own),
// and cache.max_unused.
type MirrorLimits struct {
	Mode      string
	MaxSize   int64
	MaxUnused time.Duration
}

// Limits are what one cleanup run decides by.
type Limits struct {
	Mirrors map[string]MirrorLimits
	// MaxSize is the global cache.max_size; MinFree the bytes that cache.min_free_disk keeps free on a volume of
	// Free free bytes now.
	MaxSize, MinFree, Free int64
	// Pinned holds the blobs of each mirror that a pin of the config file names.
	Pinned map[string]map[string]bool
	Now    time.Time
}

// Eviction is the end of a use, or of a blob without a use when Mirror is "".
type Eviction struct {
	Mirror, SHA256 string
	Size           int64
	Reason         string
}

// Plan is what a cleanup run evicts: the uses that end, and the blobs whose files go, because no use is left.
type Plan struct {
	Ends []Eviction
	Drop map[string]bool
	// Free is the free disk, Total the bytes of the blobs with a use, and Sizes the bytes of each mirror, once the
	// plan is applied: room reads them to tell whether the plan makes the room a store needs.
	Free, Total int64
	Sizes       map[string]int64
}

// blobState is a blob during the planning: its size, its uses left, and whether one of them keeps it.
type blobState struct {
	sum  string
	size int64
	uses []store.UseOfBlob
	kept bool
}

// last is the latest use of the blob that is left.
func (b *blobState) last() time.Time {
	var t time.Time
	for _, u := range b.uses {
		if u.LastUsed.After(t) {
			t = u.LastUsed
		}
	}
	return t
}

// planner holds the state of one plan.
type planner struct {
	l     Limits
	plan  Plan
	blobs map[string]*blobState
	total int64
	free  int64
}

// MakePlan plans a cleanup run in the order of docs/concepts/09-storage-and-cache.md, "Eviction": the uses of a
// removed mirror, of a mirror in off, and those unused past cache.max_unused; then the blobs of all mirrors, least
// recently used first, while the free disk is below cache.min_free_disk or the cache above the global
// cache.max_size; then the uses of each mirror over its own cache.max_size. A use that a pin names, or of a mirror in
// keep, is never ended by a limit, and a blob with such a use stays. A blob without a use goes.
func MakePlan(uses []store.UseOfBlob, unused []store.UnusedBlob, l Limits) Plan {
	p := &planner{l: l, plan: Plan{Drop: map[string]bool{}}, blobs: map[string]*blobState{}, free: l.Free}
	for _, b := range unused {
		p.plan.Ends = append(p.plan.Ends, Eviction{SHA256: b.SHA256, Size: b.Size, Reason: ReasonNoUse})
		p.plan.Drop[b.SHA256] = true
		p.free += b.Size
	}
	for _, u := range uses {
		p.first(u)
	}
	for _, b := range p.blobs {
		if len(b.uses) == 0 {
			p.drop(b)
		} else {
			p.total += b.size
		}
	}
	p.global()
	p.perMirror()
	p.plan.Free, p.plan.Total = p.free, p.total
	return p.plan
}

// first sorts one use: ended for its mirror or its age, or kept with its blob.
func (p *planner) first(u store.UseOfBlob) {
	b := p.blobs[u.SHA256]
	if b == nil {
		b = &blobState{sum: u.SHA256, size: u.Size}
		p.blobs[u.SHA256] = b
	}
	m, ok := p.l.Mirrors[u.Mirror]
	switch {
	case !ok:
		p.end(u, ReasonMirrorRemoved)
		return
	case m.Mode == "off":
		p.end(u, ReasonMirrorOff)
		return
	case p.keeps(u, m):
		b.kept = true
	case m.MaxUnused > 0 && p.l.Now.Sub(u.LastUsed) > m.MaxUnused:
		p.end(u, ReasonUnused)
		return
	}
	b.uses = append(b.uses, u)
}

// keeps reports whether no limit ends the use u of a mirror with the limits m.
func (p *planner) keeps(u store.UseOfBlob, m MirrorLimits) bool {
	return m.Mode == "keep" || u.Pinned || p.l.Pinned[u.Mirror][u.SHA256]
}

func (p *planner) end(u store.UseOfBlob, reason string) {
	p.plan.Ends = append(p.plan.Ends, Eviction{Mirror: u.Mirror, SHA256: u.SHA256, Size: u.Size, Reason: reason})
}

// drop marks the blob b to go, and counts its bytes as free.
func (p *planner) drop(b *blobState) {
	p.plan.Drop[b.sum] = true
	p.free += b.size
}

// global evicts the blobs of all mirrors, least recently used first, until the free disk and the global size
// hold.
func (p *planner) global() {
	order := p.byLastUse()
	for _, b := range order {
		lowDisk := p.free < p.l.MinFree
		if !lowDisk && p.total <= p.l.MaxSize {
			return
		}
		reason := ReasonMaxSize
		if lowDisk {
			reason = ReasonFreeDisk
		}
		for _, u := range b.uses {
			p.end(u, reason)
		}
		b.uses = nil
		p.total -= b.size
		p.drop(b)
	}
}

// byLastUse returns the blobs that no use keeps and that have a use left, least recently used first.
func (p *planner) byLastUse() []*blobState {
	var out []*blobState
	for _, b := range p.blobs {
		if !b.kept && len(b.uses) > 0 {
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b *blobState) int {
		return cmp.Or(a.last().Compare(b.last()), cmp.Compare(a.sum, b.sum))
	})
	return out
}

// perMirror ends the uses of each mirror over its own cache.max_size, least recently used first. A blob counts in
// full for each mirror that uses it, and goes when its last use ends.
func (p *planner) perMirror() {
	type use struct {
		u store.UseOfBlob
		b *blobState
	}
	byMirror := map[string][]use{}
	size := map[string]int64{}
	for _, b := range p.blobs {
		for _, u := range b.uses {
			byMirror[u.Mirror] = append(byMirror[u.Mirror], use{u, b})
			size[u.Mirror] += b.size
		}
	}
	for _, name := range slices.Sorted(maps.Keys(byMirror)) {
		m := p.l.Mirrors[name]
		list := byMirror[name]
		slices.SortFunc(list, func(a, b use) int {
			return cmp.Or(a.u.LastUsed.Compare(b.u.LastUsed), cmp.Compare(a.u.SHA256, b.u.SHA256))
		})
		for _, x := range list {
			if m.MaxSize <= 0 || size[name] <= m.MaxSize {
				break
			}
			if p.keeps(x.u, m) {
				continue
			}
			p.end(x.u, ReasonMirrorMaxSize)
			size[name] -= x.b.size
			x.b.uses = slices.DeleteFunc(x.b.uses, func(o store.UseOfBlob) bool { return o.Mirror == name })
			if len(x.b.uses) == 0 {
				p.total -= x.b.size
				p.drop(x.b)
			}
		}
	}
	p.plan.Sizes = size
}
