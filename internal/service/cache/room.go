// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
)

// need is the room that a store asks a cleanup run for: Bytes for a blob of Mirror.
type need struct {
	Mirror string
	Bytes  int64
}

// reserve makes the limits stricter by the room n needs, so the run leaves that room free.
func (l *Limits) reserve(n need) {
	if n.Bytes <= 0 {
		return
	}
	l.MinFree += n.Bytes
	l.MaxSize -= n.Bytes
	if m, ok := l.Mirrors[n.Mirror]; ok && m.MaxSize > 0 {
		// A mirror limit of 0 means none, so a limit the blob uses up whole stays at 1 byte.
		m.MaxSize = max(m.MaxSize-n.Bytes, 1)
		l.Mirrors[n.Mirror] = m
	}
}

// minFree returns the bytes that cache.min_free_disk keeps free on the volume.
func minFree(s *config.Settings, vol blob.Volume) int64 {
	if s.Cache.MinFreeDisk == nil {
		return 0
	}
	return vol.Size / 100 * int64(*s.Cache.MinFreeDisk)
}

// Full is a cache limit that a blob does not fit within: the setting, the mirror of a limit of a mirror, the limit
// in bytes, and the bytes that the blob would bring the cache to, or leave free on the volume.
type Full struct {
	Setting, Mirror string
	Limit, Value    int64
}

// errNoRoom is a cleanup run for a store that applied nothing, because even its whole plan would not make the room.
var errNoRoom = errors.New("the cleanup run cannot make the room")

// roomRetry is how long after a cleanup run that could not make room a store of the same mirror and at least the
// same size starts no run of its own: on a full disk each download would start one, and each reads every use. It is
// cache.FlushInterval, after which the serves that waited are written and the plan may differ.
const roomRetry = FlushInterval

// noRoom is the last store of a mirror that a cleanup run could not make room for.
type noRoom struct {
	at    time.Time
	bytes int64
}

// reaches reports whether p, once applied, keeps the limits l, which reserve made stricter by the room a store of
// mirror needs.
func (p Plan) reaches(l Limits, mirror string) bool {
	if p.Free < l.MinFree || p.Total > l.MaxSize {
		return false
	}
	m := l.Mirrors[mirror]
	return m.MaxSize <= 0 || p.Sizes[mirror] <= m.MaxSize
}

// Room reports whether a blob of n bytes, the sha256 sum, can be stored for mirror within the cache limits
// (docs/concepts/09-storage-and-cache.md, "When the limits cannot be met"). A blob that a mirror uses already takes
// no room. When it does not fit, a mirror in on runs a cleanup run that makes the room first; the run evicts nothing
// when even its whole plan would not make the room, and a blob larger than a cache.max_size starts no run at all. A
// mirror in keep evicts nothing. A mirror in off stores nothing and returns no limit. full names the limit that
// still does not hold. A failed read returns an error and true, as storing is what the node does without the check.
func (e *Evictor) Room(ctx context.Context, mirror, sum string, n int64) (ok bool, full *Full, err error) {
	s := e.o.Settings()
	l := LimitsOf(s)
	m := l.Mirrors[mirror]
	if m.Mode == "off" {
		return false, nil, nil
	}
	if uses, err := e.o.Store.UsesOfBlobs(ctx, sum); err == nil && len(uses) > 0 {
		return true, nil, nil
	}
	full, err = e.over(ctx, s, l, mirror, n)
	if err != nil || full == nil || m.Mode == "keep" || n > l.MaxSize || (m.MaxSize > 0 && n > m.MaxSize) ||
		e.failedBefore(mirror, n) {
		return full == nil, full, err
	}
	_, runErr := e.run(ctx, need{Mirror: mirror, Bytes: n})
	if errors.Is(runErr, errNoRoom) {
		e.roomMu.Lock()
		e.noRoom[mirror] = noRoom{at: e.o.Now(), bytes: n}
		e.roomMu.Unlock()
		return false, full, nil
	}
	full, err = e.over(ctx, s, l, mirror, n)
	return full == nil, full, errors.Join(runErr, err)
}

// failedBefore reports whether a cleanup run could not make room for a blob of mirror of at most n bytes within
// roomRetry.
func (e *Evictor) failedBefore(mirror string, n int64) bool {
	e.roomMu.Lock()
	defer e.roomMu.Unlock()
	f, ok := e.noRoom[mirror]
	return ok && n >= f.bytes && e.o.Now().Sub(f.at) < roomRetry
}

// over returns the first limit that a blob of n bytes for mirror would break, or nil.
func (e *Evictor) over(ctx context.Context, s *config.Settings, l Limits, mirror string, n int64) (*Full, error) {
	vol, err := e.o.Blobs.Volume()
	if err != nil {
		return nil, fmt.Errorf("read the free disk of the storage folder: %w", err)
	}
	all, per, _, err := e.o.Store.CacheSizes(ctx)
	if err != nil {
		return nil, err
	}
	if free, keep := vol.Free-n, minFree(s, vol); free < keep {
		return &Full{Setting: "cache.min_free_disk", Limit: keep, Value: free}, nil
	}
	if all.Bytes+n > l.MaxSize {
		return &Full{Setting: "cache.max_size", Limit: l.MaxSize, Value: all.Bytes + n}, nil
	}
	m := l.Mirrors[mirror]
	if m.MaxSize <= 0 {
		return nil, nil
	}
	used := n
	for _, u := range per {
		if u.Mirror == mirror {
			used += u.Bytes
		}
	}
	if used > m.MaxSize {
		return &Full{Setting: "cache.max_size", Mirror: mirror, Limit: m.MaxSize, Value: used}, nil
	}
	return nil, nil
}
