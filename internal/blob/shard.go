// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// errReplaced means the name of a file that was hashed now refers to another file: a blob was evicted and fetched
// again while the hash ran. The caller acts on the new file, never on the name alone.
var errReplaced = errors.New("file was replaced while it was checked")

// openAreas opens one root on each folder of the layout and checks that each is the folder the main root sees, so
// a later swap of a name in the main root cannot redirect these roots.
func (s *Store) openAreas() error {
	for _, a := range []struct {
		name string
		dst  **os.Root
	}{{dirTmp, &s.tmp}, {dirBlobs, &s.blobs}, {dirQuarantine, &s.quar}} {
		r, err := s.root.OpenRoot(a.name)
		if err != nil {
			return fmt.Errorf("open %s: %w", a.name, err)
		}
		*a.dst = r
		if err := s.rootDirIs(a.name, r); err != nil {
			return err
		}
	}
	return nil
}

// area returns the root of an area folder.
func (s *Store) area(a Area) (*os.Root, error) {
	switch a {
	case AreaBlobs:
		return s.blobs, nil
	case AreaQuarantine:
		return s.quar, nil
	}
	return nil, fmt.Errorf("unknown storage area %d", int(a))
}

// openShard opens the folder of d in an area as a root of its own, and creates it first when create is set. A link
// in place of the folder is refused even when it stays inside the storage folder: os.Root follows such a link, and
// one from blobs/ to quarantine/ would serve a quarantined file.
func (s *Store) openShard(a Area, d Digest, create bool) (*os.Root, error) {
	ar, err := s.area(a)
	if err != nil {
		return nil, err
	}
	if d.IsZero() {
		return nil, fmt.Errorf("%w: zero value", ErrInvalidDigest)
	}
	name := d.String()[:2]
	if create {
		err := ar.Mkdir(name, dirMode)
		if err == nil {
			err = syncDir(ar, ".")
		}
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("create %s folder %s: %w", a, name, err)
		}
	}
	li, err := ar.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("open %s file %s: %w", a, d, err)
	}
	if !li.IsDir() {
		return nil, fmt.Errorf("%w: %s folder %s is not a folder (%s)", ErrLayout, a, name, li.Mode().Type())
	}
	sr, err := ar.OpenRoot(name)
	if err != nil {
		return nil, fmt.Errorf("open %s folder %s: %w", a, name, err)
	}
	si, err := sr.Stat(".")
	if err != nil || !os.SameFile(li, si) {
		_ = sr.Close()
		return nil, fmt.Errorf("%w: %s folder %s changed while it was opened", ErrLayout, a, name)
	}
	if err := s.checkShard(a, name, sr); err != nil {
		_ = sr.Close()
		return nil, err
	}
	return sr, nil
}

// shardKey names a shard folder in Store.shards.
type shardKey struct {
	area Area
	name string
}

// checkShard checks the rights of a shard folder on its first use. A folder that mirror created inherits the rights
// of the area folder, but one that was there before, for example from a restore, may be open to other accounts, and
// a file written into it on Windows would inherit that.
func (s *Store) checkShard(a Area, name string, sr *os.Root) error {
	key := shardKey{a, name}
	if _, ok := s.shards.Load(key); ok {
		return nil
	}
	if err := checkMode(sr, ".", fmt.Sprintf("%s folder %s", a, name)); err != nil {
		return err
	}
	s.shards.Store(key, true)
	return nil
}

// rootDirIs checks that name, seen through the main root, is a chain of real folders that ends in the folder r is
// open on. A rename between two areas has to go through the main root, which follows links in parent folders.
func (s *Store) rootDirIs(name string, r *os.Root) error {
	var li fs.FileInfo
	parts := strings.Split(name, string(filepath.Separator))
	for i := range parts {
		p := filepath.Join(parts[:i+1]...)
		fi, err := s.root.Lstat(p)
		if err != nil {
			return fmt.Errorf("check %s: %w", p, err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: %s is not a folder (%s)", ErrLayout, p, fi.Mode().Type())
		}
		li = fi
	}
	ri, err := r.Stat(".")
	if err != nil {
		return fmt.Errorf("check %s: %w", name, err)
	}
	if !os.SameFile(li, ri) {
		return fmt.Errorf("%w: %s changed while the store was open", ErrLayout, name)
	}
	return nil
}

// sameName reports errReplaced unless name in r is still the file that fi describes.
func sameName(r *os.Root, name string, fi fs.FileInfo) error {
	li, err := r.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return errReplaced
	}
	if err != nil {
		return fmt.Errorf("check %s: %w", name, err)
	}
	if !os.SameFile(li, fi) {
		return errReplaced
	}
	return nil
}

// digestLocks serializes the changes to the names of one digest: place, move to quarantine, and remove. Without it,
// a move that started before an eviction and a new fetch could act on the new file.
type digestLocks struct {
	mu sync.Mutex
	m  map[Digest]*digestLock
}

type digestLock struct {
	mu   sync.Mutex
	refs int
}

// lock takes the locks of the given digests in a fixed order, so two callers never wait for each other, and returns
// the function that releases them.
func (l *digestLocks) lock(ds ...Digest) func() {
	keys := slices.Clone(ds)
	slices.SortFunc(keys, func(a, b Digest) int { return bytes.Compare(a.sum[:], b.sum[:]) })
	keys = slices.Compact(keys)
	held := make([]*digestLock, 0, len(keys))
	for _, k := range keys {
		l.mu.Lock()
		if l.m == nil {
			l.m = map[Digest]*digestLock{}
		}
		e := l.m[k]
		if e == nil {
			e = &digestLock{}
			l.m[k] = e
		}
		e.refs++
		l.mu.Unlock()
		e.mu.Lock()
		held = append(held, e)
	}
	return func() {
		for i, e := range held {
			e.mu.Unlock()
			l.mu.Lock()
			if e.refs--; e.refs == 0 {
				delete(l.m, keys[i])
			}
			l.mu.Unlock()
		}
	}
}
