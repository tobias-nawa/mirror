// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"cmp"
	"slices"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Limits of state. Starting values.
const (
	// servedPerDir is the number of indexes kept per folder: the newest, and the one before it for a client that
	// read its list shortly before the upstream changed it.
	servedPerDir = 2
	// maxScopes bounds the mirror and upstream pairs; a full table is cleared before a new pair.
	maxScopes = 1024
	// maxKnownReleases bounds the Release folders kept per scope for the lookup of a package no index names.
	maxKnownReleases = 64
	// usedWriteEvery is how often the index log is told that an index served a package, at most.
	usedWriteEvery = time.Minute
	// retryAfterError is how long a stored path is not checked again after an upstream error.
	retryAfterError = 30 * time.Second
)

// indexRef is a Packages index that a Release file fetched by the adapter lists: the file the adapter reads, its
// encoding, the sha256 of its unpacked content, which is also its cache key, and the path of its entry in the
// Release file, by which the adapter finds it again.
type indexRef struct {
	path, encoding, sum, listed string
}

func (r indexRef) key() string { return HashSHA256 + ":" + r.sum }

// folder is an index folder, such as dists/trixie/main/binary-amd64/, with its last indexes, newest first.
type folder struct {
	dir  string
	refs []indexRef
	// added is the tick of the last record, used the tick at which the folder last served a package, 0 for never.
	added, used int64
	usedWrite   time.Time
}

// scopeState is what the adapter keeps for one mirror and upstream.
type scopeState struct {
	folders  map[string]*folder
	releases []string // known Release folders, newest first
	stored   []IndexPath
	loaded   bool
	tried    map[string]tried         // stored folders that are not checked again for a while
	inflight map[string]chan struct{} // stored folders whose restore runs
}

// tried is a stored folder whose restore ended: it is not checked again before until, and failed tells that the
// upstream failed.
type tried struct {
	until  time.Time
	failed bool
}

// state holds the index folders of every scope. Beyond maxFolders folders in a scope, the folders that never served
// a package go first, oldest first, then the one that served one least recently; the folder added last stays
// (decision 0084). A client that fetches many indexes so pushes out at most one folder that served a package.
type state struct {
	mu         sync.Mutex
	scopes     map[string]*scopeState
	tick       int64
	maxFolders int
}

func newState(maxFolders int) *state {
	return &state{scopes: map[string]*scopeState{}, maxFolders: maxFolders}
}

// scope returns the state of key; the caller holds mu.
func (s *state) scope(key string) *scopeState {
	ss, ok := s.scopes[key]
	if !ok {
		if len(s.scopes) >= maxScopes {
			clear(s.scopes)
		}
		ss = &scopeState{folders: map[string]*folder{}, tried: map[string]tried{},
			inflight: map[string]chan struct{}{}}
		s.scopes[key] = ss
	}
	return ss
}

// setMax changes the bound of the folders per scope; zero or less keeps it.
func (s *state) setMax(n int) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxFolders = n
}

// add puts ref first in its folder dir. It reports whether ref is new as the latest index of the folder.
func (s *state) add(key, dir string, ref indexRef) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.scope(key)
	s.tick++
	f, ok := ss.folders[dir]
	if !ok {
		f = &folder{dir: dir}
		ss.folders[dir] = f
	}
	f.added = s.tick
	changed := len(f.refs) == 0 || f.refs[0] != ref
	refs := []indexRef{ref}
	for _, r := range f.refs {
		if r != ref && len(refs) < servedPerDir {
			refs = append(refs, r)
		}
	}
	f.refs = refs
	for len(ss.folders) > s.maxFolders {
		delete(ss.folders, victim(ss.folders, dir))
	}
	return changed
}

// victim returns the folder that goes first: the oldest that never served a package, else the one that served one
// least recently. The folder keep, which a client fetched just now, stays.
func victim(folders map[string]*folder, keep string) string {
	var out *folder
	for _, f := range folders {
		switch {
		case f.dir == keep:
		case out == nil:
			out = f
		case (f.used == 0) != (out.used == 0):
			if f.used == 0 {
				out = f
			}
		case f.used == 0 && f.added < out.added, f.used != 0 && f.used < out.used:
			out = f
		}
	}
	return out.dir
}

// folders returns a copy of the folders of key: the ones that served a package, most recently first, then the
// others, newest first.
func (s *state) folders(key string) []folder {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.scope(key)
	out := make([]folder, 0, len(ss.folders))
	for _, f := range ss.folders {
		out = append(out, folder{dir: f.dir, refs: append([]indexRef(nil), f.refs...), added: f.added, used: f.used})
	}
	slices.SortFunc(out, func(a, b folder) int {
		if (a.used == 0) != (b.used == 0) {
			return cmp.Compare(b.used, a.used) // the one that served a package first
		}
		return -cmp.Compare(cmp.Or(a.used, a.added), cmp.Or(b.used, b.added))
	})
	return out
}

// has reports whether key holds the folder dir.
func (s *state) has(key, dir string) bool {
	_, ok := s.newest(key, dir)
	return ok
}

// newest returns the newest index of the folder dir of key, and whether key holds the folder.
func (s *state) newest(key, dir string) (indexRef, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.scope(key).folders[dir]
	if !ok {
		return indexRef{}, false
	}
	return f.refs[0], true
}

// markUsed records that the folder dir served a package. It reports whether the index log is to be told, at most
// once in usedWriteEvery, and the path of the entry of the newest index.
func (s *state) markUsed(key, dir string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.scope(key).folders[dir]
	if !ok {
		return "", false
	}
	s.tick++
	f.used = s.tick
	if now.Sub(f.usedWrite) < usedWriteEvery {
		return "", false
	}
	f.usedWrite = now
	return f.refs[0].listed, true
}

// addRelease puts the Release folder dir first among the known ones of key.
func (s *state) addRelease(key, dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.scope(key)
	out := []string{dir}
	for _, d := range ss.releases {
		if d != dir && len(out) < maxKnownReleases {
			out = append(out, d)
		}
	}
	ss.releases = out
}

// releases returns the known Release folders of key, newest first.
func (s *state) releases(key string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.scope(key).releases...)
}

// storedPaths returns the stored paths of key and whether they are loaded from the index log.
func (s *state) storedPaths(key string) ([]IndexPath, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.scope(key)
	return ss.stored, ss.loaded
}

// setStored keeps paths as the stored paths of key until the next change.
func (s *state) setStored(key string, paths []IndexPath) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.scope(key)
	ss.stored, ss.loaded = paths, true
}

// storedChanged marks the stored paths of key as changed, so that the next lookup reads them again.
func (s *state) storedChanged(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scope(key).loaded = false
}

// beginRestore claims the restore of the stored folder dir. It returns run when the caller restores it, or a
// channel that closes when the restore of another request ends. When the folder was checked lately it returns
// neither, and errRetry when the upstream failed then.
func (s *state) beginRestore(key, dir string, now time.Time) (bool, chan struct{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.scope(key)
	if ch, ok := ss.inflight[dir]; ok {
		return false, ch, nil
	}
	if t := ss.tried[dir]; now.Before(t.until) {
		if t.failed {
			return false, nil, errRetry
		}
		return false, nil, nil
	}
	ch := make(chan struct{})
	ss.inflight[dir] = ch
	return true, ch, nil
}

// endRestore ends the restore of dir: the folder is not checked again before t.until; a zero t leaves it free.
func (s *state) endRestore(key, dir string, t tried) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.scope(key)
	if ch, ok := ss.inflight[dir]; ok {
		close(ch)
		delete(ss.inflight, dir)
	}
	if t.until.IsZero() {
		return
	}
	if len(ss.tried) >= 4*s.maxFolders {
		clear(ss.tried)
	}
	ss.tried[dir] = t
}

// missing remembers keys for a while: the Release files the upstream does not have, from the first miss, so that a
// client request costs at most a few upstream fetches, and the indexes that do not match their Release file.
type missing struct {
	mu    sync.Mutex
	until map[string]time.Time
	ttl   time.Duration
}

func newMissing(ttl time.Duration) *missing { return &missing{until: map[string]time.Time{}, ttl: ttl} }

func (m *missing) miss(key string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.until[key]; !ok && len(m.until) >= maxAbsent {
		clear(m.until)
	}
	m.until[key] = now.Add(m.ttl)
}

func (m *missing) has(key string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return now.Before(m.until[key])
}

// The rate of the index reads that package requests of one mirror start. A read downloads up to maxPackagesBytes
// and parses it, and a request for a made-up name can start one, so without a bound a client could make mirror
// download indexes without end. The burst is packageReads, so one request can read what it may, as after a
// restart; one read per 10 seconds lets a mirror read its indexes again within minutes. Starting values.
const (
	readsPerMinute = 6
	readBurst      = packageReads
)

// errReadRate is the answer when the package requests of a mirror started readsPerMinute index reads lately.
var errReadRate = ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable,
	"mirror reads the indexes of this mirror at a bounded rate; retry in a minute")

// readRate is a token bucket per mirror, holding up to readBurst reads and refilled at readsPerMinute.
type readRate struct {
	mu      sync.Mutex
	buckets map[string]bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

func newReadRate() *readRate { return &readRate{buckets: map[string]bucket{}} }

// allow takes one read of mirror and reports whether there was one.
func (r *readRate) allow(mirror string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.buckets[mirror]
	if !ok {
		if len(r.buckets) >= maxScopes {
			clear(r.buckets)
		}
		b = bucket{tokens: readBurst, at: now}
	}
	if elapsed := now.Sub(b.at); elapsed > 0 {
		b.tokens = min(readBurst, b.tokens+elapsed.Minutes()*readsPerMinute)
	}
	b.at = now
	if b.tokens < 1 {
		r.buckets[mirror] = b
		return false
	}
	b.tokens--
	r.buckets[mirror] = b
	return true
}
