// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
)

// Quarantine moves the blob d to quarantine, for a file with a quarantine mark. It hashes the file and files it
// under the digest of the bytes found, which is d unless the file is damaged; it returns that digest. If quarantine
// holds the same file already, the blob is removed. A missing blob returns an error that matches fs.ErrNotExist.
func (s *Store) Quarantine(ctx context.Context, d Digest) (Digest, error) {
	// A second try covers a blob that was evicted and fetched again while the first hash ran.
	for attempt := 0; ; attempt++ {
		h, err := s.hashOpen(ctx, AreaBlobs, d, nil)
		if err != nil {
			return Digest{}, err
		}
		err = s.moveToQuarantine(d, h)
		_ = h.f.Close()
		if errors.Is(err, errReplaced) && attempt == 0 {
			continue
		}
		if err != nil {
			return Digest{}, fmt.Errorf("quarantine blob %s: %w", d, err)
		}
		return h.found, nil
	}
}

// moveToQuarantine renames blobs/.../want, the file h hashed, to quarantine/.../h.found. It returns errReplaced when
// the name refers to another file by now. The folders are on one file system, so the rename copies no data
// (docs/concepts/09-storage-and-cache.md).
func (s *Store) moveToQuarantine(want Digest, h *hashed) error {
	unlock := s.locks.lock(want, h.found)
	defer unlock()
	src, err := s.openShard(AreaBlobs, want, false)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	if err := sameName(src, want.String(), h.fi); err != nil {
		return err
	}
	dst, err := s.openShard(AreaQuarantine, h.found, true)
	if err != nil {
		return err
	}
	defer func() { _ = dst.Close() }()
	done, err := existingIn(dst, h.found.String())
	if err != nil {
		return err
	}
	if done {
		// Quarantine holds the same bytes already; the name still refers to the hashed file, so it can go.
		if err := src.Remove(want.String()); err != nil {
			return fmt.Errorf("remove blob %s: %w", want, err)
		}
		return syncDir(src, ".")
	}
	// os.Root renames only inside one root, so the move goes through the main root, after a check that its path
	// leads to the two folders opened above.
	srcDir := filepath.Join(dirBlobs, want.String()[:2])
	dstDir := filepath.Join(dirQuarantine, h.found.String()[:2])
	if err := errors.Join(s.rootDirIs(srcDir, src), s.rootDirIs(dstDir, dst)); err != nil {
		return err
	}
	if err := s.root.Rename(filepath.Join(srcDir, want.String()), filepath.Join(dstDir, h.found.String())); err != nil {
		return fmt.Errorf("move blob %s to quarantine: %w", want, err)
	}
	return errors.Join(syncDir(dst, "."), syncDir(src, "."))
}

// ErrInUse means a blob is open for a serve, so eviction leaves it for its next run.
var ErrInUse = errors.New("the blob is being sent")

// Remove deletes the blob d, for eviction. A blob that a File of Open holds is left with ErrInUse; an Open that
// starts after Remove finds no file. A missing blob returns an error that matches fs.ErrNotExist.
func (s *Store) Remove(d Digest) error {
	s.holdMu.Lock()
	defer s.holdMu.Unlock()
	if s.held[d] > 0 {
		return fmt.Errorf("remove blob %s: %w", d, ErrInUse)
	}
	return s.remove(AreaBlobs, d)
}

// DeleteQuarantined deletes the quarantined file d, on an admin request.
func (s *Store) DeleteQuarantined(d Digest) error {
	return s.remove(AreaQuarantine, d)
}

func (s *Store) remove(a Area, d Digest) error {
	if d.IsZero() {
		return fmt.Errorf("%w: zero value", ErrInvalidDigest)
	}
	unlock := s.locks.lock(d)
	defer unlock()
	sr, err := s.openShard(a, d, false)
	if err != nil {
		return err
	}
	defer func() { _ = sr.Close() }()
	name := d.String()
	li, err := sr.Lstat(name)
	if err != nil {
		return fmt.Errorf("remove %s file %s: %w", a, d, err)
	}
	if li.IsDir() {
		return fmt.Errorf("%w: %s file %s is a folder", ErrLayout, a, d)
	}
	if err := sr.Remove(name); err != nil {
		return fmt.Errorf("remove %s file %s: %w", a, d, err)
	}
	return syncDir(sr, ".")
}

// InQuarantine reports whether quarantine holds a file under d. It reads no content: a serve asks only to refuse the
// file, and no serve reads from quarantine.
func (s *Store) InQuarantine(d Digest) (bool, error) {
	f, _, err := s.openRegular(AreaQuarantine, d)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	}
	_ = f.Close()
	return true, nil
}
