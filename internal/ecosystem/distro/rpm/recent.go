// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

import (
	"sync"

	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// Limits of recentIndexes. A client that read repomd.xml shortly before the upstream changed it asks for a
// package of the list it read; the adapter keeps the keys of the last lists of each repository for it. Starting
// values.
const (
	recentPerRoot = 4
	maxRecentRoot = 1024
)

// recentIndexes remembers, per repository folder, the cache keys of the package lists read for it, newest first.
type recentIndexes struct {
	mu    sync.Mutex
	roots map[string][]string
}

func newRecentIndexes() *recentIndexes { return &recentIndexes{roots: map[string][]string{}} }

// add puts key first in the list of root.
func (r *recentIndexes) add(root, key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.roots[root]; !ok && len(r.roots) >= maxRecentRoot {
		clear(r.roots)
	}
	keys := []string{key}
	for _, k := range r.roots[root] {
		if k != key && len(keys) < recentPerRoot {
			keys = append(keys, k)
		}
	}
	r.roots[root] = keys
}

// lookup finds href in a package list read for root that the cache still holds.
func (r *recentIndexes) lookup(c *distro.Cache[*index], root, href string) (pkgFile, bool) {
	r.mu.Lock()
	keys := append([]string(nil), r.roots[root]...)
	r.mu.Unlock()
	for _, k := range keys {
		if idx, ok := c.Peek(k); ok {
			if p, ok := idx.lookup(href); ok {
				return p, true
			}
		}
	}
	return pkgFile{}, false
}
