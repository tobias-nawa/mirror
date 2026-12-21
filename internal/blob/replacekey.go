// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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

// Replace writes a new key to keyPath in place of the old one, moves every blob in the encrypted format that does
// not open with the new key to quarantine under the sha256 of its bytes, so the next request fetches it again and
// checks it against its hash record, and then writes the key id of the new key. It returns the number of blobs it
// moved, also on an error. A run that stops half way leaves a key id that does not match, so mirror refuses to
// start until a new run finishes.
func (r *KeyReplacer) Replace(ctx context.Context, keyPath string) (int, error) {
	if err := writeKey(keyPath, os.Rename); err != nil {
		return 0, err
	}
	if err := syncFolder(filepath.Dir(keyPath)); err != nil {
		return 0, fmt.Errorf("sync the folder of the key file: %w", pathless(err))
	}
	k, err := ReadKey(keyPath)
	if err != nil {
		return 0, err
	}
	if _, err := fileAEAD(k, make([]byte, saltSize)); err != nil {
		return 0, fmt.Errorf("the key of encrypted blobs cannot be used: %w", err)
	}
	s := r.s
	s.key = k
	moved := 0
	err = s.eachBlob(func(d Digest) error {
		ok, err := s.dropUnopened(ctx, d)
		if ok {
			moved++
		}
		return err
	})
	if err != nil {
		return moved, err
	}
	return moved, s.writeKeyID(keyID(k))
}

// syncFolder syncs the folder dir, so the new name of the key file survives a crash.
func syncFolder(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	return errors.Join(syncDir(root, "."), root.Close())
}

// dropUnopened moves the blob d to quarantine when it is in the encrypted format and does not open with the key of
// the store. Any other blob stays: a damaged plain file is the work of the scrub.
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
	if err := s.moveToQuarantine(d, h); err != nil {
		return false, fmt.Errorf("move blob %s to quarantine: %w", d, err)
	}
	return true, nil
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
