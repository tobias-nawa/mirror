// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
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
	// seal is set for an encrypted blob: Fill writes through it, and Reader decrypts.
	seal *sealWriter
}

// CreateTemp creates an empty temp file with a random name and mode 0600. The create fails if the name exists. On
// Windows the file gets the access list that it inherits from tmp/, which Open checked; os.Root takes no security
// descriptor. CreateTemp checks the rights of the new file on its handle and removes a file that another account
// could read, before a byte is written. Commit renames the file within the storage folder, and a rename within one
// volume keeps the access list of the file
// (https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw, "Remarks": only a move across
// volumes does not move the security descriptor).
func (s *Store) CreateTemp() (*Temp, error) {
	var b [16]byte
	// crypto/rand.Read never returns an error (package crypto/rand).
	_, _ = rand.Read(b[:])
	name := hex.EncodeToString(b[:])
	f, err := s.tmp.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return nil, fmt.Errorf("create temp file: %w", err)
	}
	if err := checkHandle("temp file", f); err != nil {
		return nil, errors.Join(err, f.Close(), s.tmp.Remove(name))
	}
	return &Temp{s: s, f: f, name: name}, nil
}

// CreateEncryptedTemp is CreateTemp for a file of an upstream that needs credentials: Fill encrypts the content with
// the key of the store before it reaches the disk, and Reader and the read path decrypt it (decision 0072). A store
// without a key returns ErrNoKey.
func (s *Store) CreateEncryptedTemp() (*Temp, error) {
	if s.key == nil {
		return nil, ErrNoKey
	}
	t, err := s.CreateTemp()
	if err != nil {
		return nil, err
	}
	if t.seal, err = newSealWriter(t.f, s.key); err != nil {
		return nil, errors.Join(fmt.Errorf("write temp file: %w", err), t.Discard())
	}
	return t, nil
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
	// The hash is of the plain bytes, also for an encrypted blob: the name and the hash record are the sha256 of
	// what the upstream sent (docs/concepts/09-storage-and-cache.md, "Encrypted blobs").
	var disk io.Writer = t.f
	if t.seal != nil {
		disk = t.seal
	}
	w := io.MultiWriter(disk, h)
	// One byte past the limit tells a file at the limit from a larger one. No file reaches math.MaxInt64 bytes, so
	// that limit is read as is instead of overflowing.
	limit := maxSize
	if limit < math.MaxInt64 {
		limit++
	}
	n, err := io.Copy(w, io.LimitReader(r, limit))
	if err != nil {
		_ = t.Discard()
		return Digest{}, n, fmt.Errorf("write temp file: %w", err)
	}
	if n > maxSize {
		_ = t.Discard()
		return Digest{}, n, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, maxSize)
	}
	if t.seal != nil {
		if err := t.seal.Close(); err != nil {
			_ = t.Discard()
			return Digest{}, n, fmt.Errorf("write temp file: %w", err)
		}
	}
	// A sha256 sum always has 32 bytes.
	d, _ := DigestFromBytes(h.Sum(nil))
	t.digest, t.size, t.filled = d, n, true
	return d, n, nil
}

// DiskSize returns the size the filled temp file takes on disk, and its blob after Commit: the content size, plus
// the overhead of the format for an encrypted blob. It is 0 before Fill.
func (t *Temp) DiskSize() int64 {
	if !t.filled || t.seal == nil {
		return t.size
	}
	return SealedSize(t.size)
}

// Reader returns the content of a filled temp file, for a check that reads inside the file before Commit, or to
// serve a file that is not stored. An encrypted temp file reads as its plain content, and each chunk is
// authenticated when it is read. It is valid until Commit or Discard.
func (t *Temp) Reader() (*io.SectionReader, error) {
	if t.closed || !t.filled {
		return nil, ErrTempState
	}
	var r io.ReaderAt = t.f
	if t.seal != nil {
		r = newSealedReader(t.f, t.seal.aead, t.seal.header, t.size)
	}
	return io.NewSectionReader(r, 0, t.size), nil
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
	fi, err := t.f.Stat()
	if err != nil {
		_ = t.Discard()
		return fmt.Errorf("check temp file: %w", err)
	}
	t.closed = true
	if err := t.f.Close(); err != nil {
		_ = t.s.tmp.Remove(t.name)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := t.s.place(t.name, t.digest, fi, t.seal == nil); err != nil {
		_ = t.s.tmp.Remove(t.name)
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
	return errors.Join(t.f.Close(), t.s.tmp.Remove(t.name))
}

// place renames the temp file tmp, which fi describes, to the name of d under blobs/. When the blob exists, from an
// earlier download or one that ran at the same time, the temp file goes (step 7 of the write path): the name is the
// hash, so both hold the same bytes, and the read path checks them anyway. One exception: a plain temp file, from a
// public mirror, replaces an encrypted blob, which a public mirror never serves; the content is the same, and it
// came from a public upstream. Where the encrypted blob cannot be replaced, such as on a Windows file system that
// refuses a rename over an open file, it stays and the temp file goes: the caller downloaded and verified the same
// bytes, so it may serve them from the blob that holds them.
func (s *Store) place(tmp string, d Digest, fi fs.FileInfo, plain bool) error {
	unlock := s.locks.lock(d)
	defer unlock()
	sr, err := s.openShard(AreaBlobs, d, true)
	if err != nil {
		return err
	}
	defer func() { _ = sr.Close() }()
	name := d.String()
	done, err := existingIn(sr, name)
	if err != nil || done && !(plain && s.sealedBlob(d)) {
		return errors.Join(err, s.tmp.Remove(tmp))
	}
	if err := sameName(s.tmp, tmp, fi); err != nil {
		return fmt.Errorf("store blob %s: temp file: %w", d, err)
	}
	// os.Root renames only inside one root, so the rename goes through the main root, after a check that its path
	// leads to the two folders in use.
	shard := filepath.Join(dirBlobs, name[:2])
	if err := errors.Join(s.rootDirIs(dirTmp, s.tmp), s.rootDirIs(shard, sr)); err != nil {
		return err
	}
	if err := s.rename(filepath.Join(dirTmp, tmp), filepath.Join(shard, name)); err != nil {
		if done {
			return s.tmp.Remove(tmp)
		}
		return fmt.Errorf("store blob %s: %w", d, err)
	}
	return syncDir(sr, ".")
}

// sealedBlob reports whether the blob d opens as an encrypted blob with the content of its name. Any other state
// keeps the blob as it is; the read path checks it.
func (s *Store) sealedBlob(d Digest) bool {
	h, err := s.hashOpen(context.Background(), AreaBlobs, d, nil)
	if err != nil {
		return false
	}
	defer func() { _ = h.f.Close() }()
	return h.found == d && h.aead != nil
}

// existingIn reports whether a regular file has the name in r. Anything else in its place is an error.
func existingIn(r *os.Root, name string) (bool, error) {
	li, err := r.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("check %s: %w", name, err)
	case !li.Mode().IsRegular():
		return false, fmt.Errorf("%w: %s is not a regular file (%s)", ErrLayout, name, li.Mode().Type())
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
	// Encrypt stores the blob encrypted, for a file of an upstream that needs credentials. The store needs a key.
	Encrypt bool
}

// Write runs the whole write path for a file whose sha256 is known and that needs no other check before Commit: it
// stores the content of r as a blob and returns its digest and size. Other content returns ErrDigest.
func (s *Store) Write(r io.Reader, opts WriteOptions) (Digest, int64, error) {
	if opts.Expect.IsZero() {
		return Digest{}, 0, fmt.Errorf("%w: no expected sha256 given", ErrDigest)
	}
	create := s.CreateTemp
	if opts.Encrypt {
		create = s.CreateEncryptedTemp
	}
	t, err := create()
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
