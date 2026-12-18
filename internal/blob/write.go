// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Errors of the write path.
var (
	// ErrTooLarge means the content went over the size limit. The temp file is removed.
	ErrTooLarge = errors.New("file is larger than the size limit")
	// ErrDigest means the content does not have the digest the caller expected. The temp file is removed.
	ErrDigest = errors.New("file does not have the expected sha256")
	// ErrTempState means a Temp method was called out of order: Fill once, then Reader or Commit.
	ErrTempState = errors.New("temp file used out of order")
)

// Temp is a download in tmp/ that is not verified yet. The steps are Fill, the caller's checks (on Reader), and
// Commit; Discard removes the file at any step. Call Discard in a defer: after Commit it does nothing. A Temp is not
// safe for concurrent use.
type Temp struct {
	s      *Store
	f      *os.File
	name   string
	digest Digest
	size   int64
	filled bool
	closed bool
}

// CreateTemp creates an empty temp file with a random name and mode 0600. The create fails if the name exists.
func (s *Store) CreateTemp() (*Temp, error) {
	var b [16]byte
	// crypto/rand.Read never returns an error (package crypto/rand).
	_, _ = rand.Read(b[:])
	name := filepath.Join(dirTmp, hex.EncodeToString(b[:]))
	f, err := s.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return nil, fmt.Errorf("create temp file: %w", err)
	}
	return &Temp{s: s, f: f, name: name}, nil
}

// Fill copies r into the temp file and hashes the bytes as they arrive. More than maxSize bytes return ErrTooLarge.
// On any error the temp file is removed. Fill runs once per Temp.
func (t *Temp) Fill(r io.Reader, maxSize int64) (Digest, int64, error) {
	if t.closed || t.filled {
		return Digest{}, 0, ErrTempState
	}
	if maxSize <= 0 {
		_ = t.Discard()
		return Digest{}, 0, fmt.Errorf("size limit %d: must be at least 1 byte", maxSize)
	}
	h := sha256.New()
	// TODO(#120): a blob of an upstream with credentials is encrypted here, between the hash of the plain bytes and
	// the disk, once decision 0026 has its chunk format. File and the scrub then decrypt before they hash.
	w := io.MultiWriter(t.f, h)
	// One byte past the limit tells a file at the limit from a larger one.
	n, err := io.Copy(w, io.LimitReader(r, maxSize+1))
	if err != nil {
		_ = t.Discard()
		return Digest{}, n, fmt.Errorf("write temp file: %w", err)
	}
	if n > maxSize {
		_ = t.Discard()
		return Digest{}, n, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, maxSize)
	}
	d, err := DigestFromBytes(h.Sum(nil))
	if err != nil {
		_ = t.Discard()
		return Digest{}, n, err
	}
	t.digest, t.size, t.filled = d, n, true
	return d, n, nil
}

// Reader returns the content of a filled temp file, for a check that reads inside the file before Commit, or to
// serve a file that is not stored. It is valid until Commit or Discard.
func (t *Temp) Reader() (*io.SectionReader, error) {
	if t.closed || !t.filled {
		return nil, ErrTempState
	}
	return io.NewSectionReader(t.f, 0, t.size), nil
}

// Commit gives a filled temp file its name under blobs/. want is the digest the caller verified against the hash
// record and the upstream metadata; Commit refuses a zero or different value, so no file is stored that the caller
// did not check. It syncs the file, renames it, and syncs the folder. If the blob exists already, the temp file is
// removed. On any error the temp file is removed and nothing has the final name.
func (t *Temp) Commit(want Digest) error {
	if t.closed || !t.filled {
		return ErrTempState
	}
	if want.IsZero() || want != t.digest {
		_ = t.Discard()
		return fmt.Errorf("%w: computed %s, caller verified %q", ErrDigest, t.digest, want.String())
	}
	if err := t.f.Sync(); err != nil {
		_ = t.Discard()
		return fmt.Errorf("sync temp file: %w", err)
	}
	// Windows cannot rename a file that is open.
	t.closed = true
	if err := t.f.Close(); err != nil {
		_ = t.s.root.Remove(t.name)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := t.s.place(t.name, t.digest); err != nil {
		_ = t.s.root.Remove(t.name)
		return err
	}
	return nil
}

// Discard closes and removes the temp file. It does nothing after Commit or an earlier Discard.
func (t *Temp) Discard() error {
	if t.closed {
		return nil
	}
	t.closed = true
	return errors.Join(t.f.Close(), t.s.root.Remove(t.name))
}

// place renames the temp file tmp to the name of d under blobs/. When the blob exists, from an earlier download or
// one that ran at the same time, the temp file goes (step 7 of the write path): the name is the hash, so both hold
// the same bytes, and the read path checks them anyway.
func (s *Store) place(tmp string, d Digest) error {
	shard, err := shardOf(AreaBlobs, d)
	if err != nil {
		return err
	}
	if err := s.mkShard(shard); err != nil {
		return err
	}
	dst := filepath.Join(shard, d.String())
	if done, err := s.existing(dst); done || err != nil {
		return errors.Join(err, s.root.Remove(tmp))
	}
	if err := s.root.Rename(tmp, dst); err != nil {
		// A rename can fail on Windows while another writer's rename of the same blob runs.
		if done, _ := s.existing(dst); done {
			return s.root.Remove(tmp)
		}
		return fmt.Errorf("store blob %s: %w", d, err)
	}
	return syncDir(s.root, shard)
}

// existing reports whether a regular file has the name dst. Anything else in its place is an error.
func (s *Store) existing(dst string) (bool, error) {
	li, err := s.root.Lstat(dst)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("check %s: %w", filepath.Base(dst), err)
	case !li.Mode().IsRegular():
		return false, fmt.Errorf("%w: blob %s is not a regular file (%s)", ErrLayout, filepath.Base(dst), li.Mode().Type())
	}
	return true, nil
}

// WriteOptions are the limits of Write.
type WriteOptions struct {
	// MaxSize is the largest file in bytes, at least 1.
	MaxSize int64
	// Expect is the sha256 the content must have, from the hash record or the upstream metadata. It is required:
	// for an upstream that names another hash, use CreateTemp, Fill, and Commit, and check that hash in between.
	Expect Digest
}

// Write runs the whole write path for a file whose sha256 is known and that needs no other check before Commit: it
// stores the content of r as a blob and returns its digest and size. Other content returns ErrDigest.
func (s *Store) Write(r io.Reader, opts WriteOptions) (Digest, int64, error) {
	if opts.Expect.IsZero() {
		return Digest{}, 0, fmt.Errorf("%w: no expected sha256 given", ErrDigest)
	}
	t, err := s.CreateTemp()
	if err != nil {
		return Digest{}, 0, err
	}
	defer func() { _ = t.Discard() }()
	d, n, err := t.Fill(r, opts.MaxSize)
	if err != nil {
		return Digest{}, n, err
	}
	if opts.Expect != d {
		return Digest{}, n, fmt.Errorf("%w: want %s, got %s", ErrDigest, opts.Expect, d)
	}
	if err := t.Commit(d); err != nil {
		return Digest{}, n, err
	}
	return d, n, nil
}
