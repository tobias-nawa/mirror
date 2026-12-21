// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import "sync"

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
}

// servedDir is one index folder, such as dists/trixie/main/binary-amd64/, with its last indexes, newest first.
type servedDir struct {
	dir  string
	refs []indexRef
}

func newServedIndexes() *servedIndexes { return &servedIndexes{scopes: map[string][]servedDir{}} }

// add puts ref first, both in its folder and among the folders of scope.
func (s *servedIndexes) add(scope, dir string, ref indexRef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.scopes[scope]; !ok && len(s.scopes) >= maxServedScopes {
		clear(s.scopes)
	}
	d := servedDir{dir: dir, refs: []indexRef{ref}}
	dirs := []servedDir{d}
	for _, old := range s.scopes[scope] {
		if old.dir != dir {
			if len(dirs) < maxServedDirs {
				dirs = append(dirs, old)
			}
			continue
		}
		for _, r := range old.refs {
			if r != ref && len(dirs[0].refs) < servedPerDir {
				dirs[0].refs = append(dirs[0].refs, r)
			}
		}
	}
	s.scopes[scope] = dirs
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
