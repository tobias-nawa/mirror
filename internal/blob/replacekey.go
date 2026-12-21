// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// KeyReplacer holds the lock of a storage folder for the replacement of its key, while mirror is stopped
// (decision 0072, "The operator replaces the key").
type KeyReplacer struct {
	s *Store
}

// OpenKeyReplacer takes the lock of the storage folder at dir as Open does, so it fails with ErrLocked while mirror
// runs. It reads no key and does not check the key id: the key may be lost.
func OpenKeyReplacer(dir string) (*KeyReplacer, error) {
	s, err := open(dir, nil, true)
	if err != nil {
		return nil, err
	}
	return &KeyReplacer{s: s}, nil
}

// Close releases the lock.
func (r *KeyReplacer) Close() error { return r.s.Close() }

// Replace writes a new key to keyPath in place of the old one and deletes every blob in the encrypted format that
// does not open with it; the next request fetches such a file again and checks it against its hash record. The
// blobs are deleted, not moved to quarantine: a leaked old key must not open a later copy of the folder. It records
// the run in key-replaced before it changes anything, and again with the count and the new key id before it writes
// that key id, so the next start logs the replacement also after a crash. A run after one that stopped half way
// continues its record. A finished run that stopped before it wrote the key id gets the key id now, so neither the
// start nor the command waits for the other; any other finished run that no start logged yet refuses a new one with
// ErrReplacementNotLogged.
func (r *KeyReplacer) Replace(ctx context.Context, keyPath, actor string, now time.Time) (KeyReplacement, error) {
	s := r.s
	m, found, err := s.readReplaced()
	switch {
	case err != nil:
		return KeyReplacement{}, err
	case found && m.Complete:
		return r.finish(keyPath, m)
	case !found:
		m = newRun(actor, now)
	}
	if err := s.writeReplaced(m); err != nil {
		return m, err
	}
	k, err := r.newKey(keyPath)
	if err != nil {
		return m, err
	}
	s.key = k
	err = s.eachBlob(func(d Digest) error {
		ok, err := s.dropUnopened(ctx, d)
		if ok {
			m.Removed++
		}
		return err
	})
	if err != nil {
		return m, errors.Join(err, s.writeReplaced(m))
	}
	m.Complete = true
	copy(m.keyID[:], keyID(k))
	if err := s.writeReplaced(m); err != nil {
		return m, err
	}
	m.Current = true
	return m, s.writeKeyID(keyID(k))
}

// finish writes the key id of a finished run whose key file holds its new key, when the folder does not hold that
// key id yet: the run stopped between its last record and the key id.
func (r *KeyReplacer) finish(keyPath string, m KeyReplacement) (KeyReplacement, error) {
	k, err := ReadKey(keyPath)
	if err != nil || subtle.ConstantTimeCompare(m.keyID[:], keyID(k)) != 1 {
		return m, ErrReplacementNotLogged
	}
	got, err := r.s.readKeyID()
	switch {
	case err == nil && subtle.ConstantTimeCompare(got, m.keyID[:]) == 1:
		return m, ErrReplacementNotLogged
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return m, err
	}
	m.Current = true
	return m, r.s.writeKeyID(m.keyID[:])
}

// newKey writes a new key over the file at keyPath and reads it back as the start does.
func (r *KeyReplacer) newKey(keyPath string) (*Key, error) {
	if err := writeKey(keyPath, os.Rename); err != nil {
		return nil, err
	}
	if err := syncFolder(filepath.Dir(keyPath)); err != nil {
		return nil, fmt.Errorf("sync the folder of the key file: %w", pathless(err))
	}
	k, err := ReadKey(keyPath)
	if err != nil {
		return nil, err
	}
	if _, err := fileAEAD(k, make([]byte, saltSize)); err != nil {
		return nil, fmt.Errorf("the key of encrypted blobs cannot be used: %w", err)
	}
	return k, nil
}

// syncFolder syncs the folder dir, so the new name of the key file survives a crash.
func syncFolder(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	return errors.Join(syncDir(root, "."), root.Close())
}

// dropUnopened deletes the blob d when it is in the encrypted format and does not open with the key of the store,
// and syncs its shard folder. Any other blob stays: a damaged plain file is the work of the scrub.
func (s *Store) dropUnopened(ctx context.Context, d Digest) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	h, err := s.hashOpen(ctx, AreaBlobs, d, nil)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = h.f.Close() }()
	if h.found == d || !h.keyFailed {
		return false, nil
	}
	unlock := s.locks.lock(d)
	defer unlock()
	sr, err := s.openShard(AreaBlobs, d, false)
	if err != nil {
		return false, err
	}
	defer func() { _ = sr.Close() }()
	if err := sameName(sr, d.String(), h.fi); err != nil {
		return false, err
	}
	if err := sr.Remove(d.String()); err != nil {
		return false, fmt.Errorf("delete blob %s: %w", d, err)
	}
	return true, syncDir(sr, ".")
}

// eachBlob calls fn for every file under blobs/ whose name is a digest in its own shard, in name order.
func (s *Store) eachBlob(fn func(Digest) error) error {
	shards, err := readDir(s.blobs, ".")
	if err != nil {
		return err
	}
	for _, sh := range shards {
		if !sh.IsDir() || !isShardName(sh.Name()) {
			continue
		}
		entries, err := readDir(s.blobs, sh.Name())
		if err != nil {
			return err
		}
		for _, e := range entries {
			d, err := ParseDigest(e.Name())
			if err != nil || !e.Type().IsRegular() || d.String()[:2] != sh.Name() {
				continue
			}
			if err := fn(d); err != nil {
				return err
			}
		}
	}
	return nil
}
