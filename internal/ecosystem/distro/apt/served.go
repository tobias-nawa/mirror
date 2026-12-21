// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"sync"
	"time"
)

// Limits of servedIndexes. Starting values: a mirror of Debian with three suites, four components, and two
// architectures serves 24 Packages indexes.
const (
	maxServedDirs   = 64
	servedPerDir    = 2
	maxServedScopes = 1024
)

// indexRef is a Packages index that a Release file fetched by the adapter lists: the file the adapter reads, its
// encoding, and the sha256 of its unpacked content, which is also its cache key.
type indexRef struct {
	path, encoding, sum string
}

// servedIndexes remembers, per mirror and upstream, the Packages indexes that clients fetched, newest first. A
// package path names no suite, so the adapter looks a package up in these. Only an index that a Release file of
// the upstream lists is added; a client cannot add a path of its own.
type servedIndexes struct {
	mu     sync.Mutex
	scopes map[string][]servedDir
	// tried holds when a stored path was last checked against its Release file, by scope and path.
	tried map[string]time.Time
}

// servedDir is one index folder, such as dists/trixie/main/binary-amd64/, with its last indexes, newest first.
type servedDir struct {
	dir  string
	refs []indexRef
}

func newServedIndexes() *servedIndexes {
	return &servedIndexes{scopes: map[string][]servedDir{}, tried: map[string]time.Time{}}
}

// add puts ref first, both in its folder and among the folders of scope. It reports whether ref is new as the
// latest index of its folder.
func (s *servedIndexes) add(scope, dir string, ref indexRef) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.scopes[scope]; !ok && len(s.scopes) >= maxServedScopes {
		clear(s.scopes)
	}
	d := servedDir{dir: dir, refs: []indexRef{ref}}
	dirs := []servedDir{d}
	changed := true
	for _, old := range s.scopes[scope] {
		if old.dir != dir {
			if len(dirs) < maxServedDirs {
				dirs = append(dirs, old)
			}
			continue
		}
		changed = old.refs[0] != ref
		for _, r := range old.refs {
			if r != ref && len(dirs[0].refs) < servedPerDir {
				dirs[0].refs = append(dirs[0].refs, r)
			}
		}
	}
	s.scopes[scope] = dirs
	return changed
}

// has reports whether scope has an index in the folder dir.
func (s *servedIndexes) has(scope, dir string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.scopes[scope] {
		if d.dir == dir {
			return true
		}
	}
	return false
}

// tryRestore reports whether the stored path key may be checked again at now, and if so marks it, so that a
// package that no index names does not make the adapter read the same Release file on every request.
func (s *servedIndexes) tryRestore(key string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if at, ok := s.tried[key]; ok && now.Sub(at) < absentTTL {
		return false
	}
	if len(s.tried) >= maxServedScopes*maxServedDirs {
		clear(s.tried)
	}
	s.tried[key] = now
	return true
}

// dirs returns a copy of the folders of scope.
func (s *servedIndexes) dirs(scope string) []servedDir {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]servedDir, len(s.scopes[scope]))
	for i, d := range s.scopes[scope] {
		out[i] = servedDir{dir: d.dir, refs: append([]indexRef(nil), d.refs...)}
	}
	return out
}
