// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
)

// Quarantine moves the blob d to quarantine, for a file with a quarantine mark. It hashes the file and files it
// under the digest of the bytes found, which is d unless the file is damaged; it returns that digest. If quarantine
// holds the same file already, the blob is removed. A missing blob returns an error that matches fs.ErrNotExist.
func (s *Store) Quarantine(ctx context.Context, d Digest) (Digest, error) {
	f, err := s.openRegular(AreaBlobs, d)
	if err != nil {
		return Digest{}, err
	}
	found, _, err := hashFile(ctx, f, nil)
	// Windows cannot move a file that is open.
	_ = f.Close()
	if err != nil {
		return Digest{}, fmt.Errorf("check blob %s: %w", d, err)
	}
	if err := s.moveToQuarantine(d, found); err != nil {
		return Digest{}, err
	}
	return found, nil
}

// moveToQuarantine renames blobs/.../want to quarantine/.../found. The folders are on one file system, so the rename
// copies no data (docs/concepts/09-storage-and-cache.md).
func (s *Store) moveToQuarantine(want, found Digest) error {
	src, err := pathOf(AreaBlobs, want)
	if err != nil {
		return err
	}
	shard, err := shardOf(AreaQuarantine, found)
	if err != nil {
		return err
	}
	if err := s.mkShard(shard); err != nil {
		return err
	}
	dst := filepath.Join(shard, found.String())
	if li, err := s.root.Lstat(dst); err == nil && li.Mode().IsRegular() {
		// The same content is in quarantine already. Removing the blob is all that is left to do.
		return s.remove(AreaBlobs, want)
	}
	if err := s.root.Rename(src, dst); err != nil {
		return fmt.Errorf("move blob %s to quarantine: %w", want, err)
	}
	return errors.Join(syncDir(s.root, shard), syncDir(s.root, filepath.Dir(src)))
}

// Remove deletes the blob d, for eviction. The caller skips a blob that is being sent; on Windows the removal of an
// open file fails. A missing blob returns an error that matches fs.ErrNotExist.
func (s *Store) Remove(d Digest) error {
	return s.remove(AreaBlobs, d)
}

// DeleteQuarantined deletes the quarantined file d, on an admin request.
func (s *Store) DeleteQuarantined(d Digest) error {
	return s.remove(AreaQuarantine, d)
}

func (s *Store) remove(a Area, d Digest) error {
	name, err := pathOf(a, d)
	if err != nil {
		return err
	}
	li, err := s.root.Lstat(name)
	if err != nil {
		return fmt.Errorf("remove %s file %s: %w", a, d, err)
	}
	if li.IsDir() {
		return fmt.Errorf("%w: %s file %s is a folder", ErrLayout, a, d)
	}
	if err := s.root.Remove(name); err != nil {
		return fmt.Errorf("remove %s file %s: %w", a, d, err)
	}
	return syncDir(s.root, filepath.Dir(name))
}
