// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrMismatch matches every *MismatchError.
var ErrMismatch = errors.New("content does not match its sha256 name")

// MismatchError reports a stored file whose content no longer has the digest of its name.
type MismatchError struct {
	Area  Area   // where the file was
	Want  Digest // the digest of the name
	Found Digest // the digest of the bytes found
	// Quarantined is true when the file was moved to quarantine under Found. It is false for a file that was
	// in quarantine already, and when the move failed; MoveErr then holds the reason.
	Quarantined bool
	MoveErr     error
}

func (e *MismatchError) Error() string {
	msg := fmt.Sprintf("%s file %s does not match its content, found sha256 %s", e.Area, e.Want, e.Found)
	switch {
	case e.Quarantined:
		msg += "; moved to quarantine"
	case e.MoveErr != nil:
		msg += "; move to quarantine failed: " + e.MoveErr.Error()
	}
	return msg
}

// Is makes errors.Is(err, ErrMismatch) true.
func (e *MismatchError) Is(target error) bool {
	return target == ErrMismatch
}

// readBuf is the size of one read while hashing. 256 KiB keeps the number of reads low and the memory per read
// small; at a scrub rate of 32 MB per second it is about 8 ms of reading.
const readBuf = 256 << 10

// File is a stored file whose full content matched its digest when it was opened. It reads from the same open file
// that was hashed, so a swap of the file on disk after the check is not served (rule 4 of
// docs/concepts/09-storage-and-cache.md). It reads at most the bytes that were hashed.
type File struct {
	f      *os.File
	sr     *io.SectionReader
	digest Digest
}

// Read reads from the verified content.
func (f *File) Read(p []byte) (int, error) { return f.sr.Read(p) }

// ReadAt reads from the verified content at an offset, for range requests.
func (f *File) ReadAt(p []byte, off int64) (int, error) { return f.sr.ReadAt(p, off) }

// Seek moves within the verified content.
func (f *File) Seek(offset int64, whence int) (int64, error) { return f.sr.Seek(offset, whence) }

// Size returns the number of verified bytes.
func (f *File) Size() int64 { return f.sr.Size() }

// Digest returns the digest the content matched.
func (f *File) Digest() Digest { return f.digest }

// Close closes the file.
func (f *File) Close() error { return f.f.Close() }

// Open opens the blob d for a serve. It hashes the whole file first and returns it only if the hash is d. On a
// mismatch it moves the file to quarantine under the digest of the bytes found and returns a *MismatchError: the
// caller records the blob as absent and fetches it again. A missing blob returns an error that matches fs.ErrNotExist.
func (s *Store) Open(ctx context.Context, d Digest) (*File, error) {
	return s.openVerified(ctx, AreaBlobs, d)
}

// ExportQuarantined opens a quarantined file for analysis through the admin port. No serve may call it. The content
// is checked against its name like a blob, but a mismatch moves nothing.
func (s *Store) ExportQuarantined(ctx context.Context, d Digest) (*File, error) {
	return s.openVerified(ctx, AreaQuarantine, d)
}

func (s *Store) openVerified(ctx context.Context, a Area, d Digest) (*File, error) {
	f, err := s.openRegular(a, d)
	if err != nil {
		return nil, err
	}
	found, n, err := hashFile(ctx, f, nil)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("check %s file %s: %w", a, d, err)
	}
	if found != d {
		// Windows cannot move a file that is open.
		_ = f.Close()
		return nil, s.mismatch(a, d, found)
	}
	return &File{f: f, sr: io.NewSectionReader(f, 0, n), digest: d}, nil
}

// openRegular opens the file of d in an area through the root. A link in its place is refused even when it stays
// inside the folder: the layout has no links, so one is the work of someone else.
func (s *Store) openRegular(a Area, d Digest) (*os.File, error) {
	name, err := pathOf(a, d)
	if err != nil {
		return nil, err
	}
	li, err := s.root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("open %s file %s: %w", a, d, err)
	}
	if !li.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s file %s is not a regular file (%s)", ErrLayout, a, d, li.Mode().Type())
	}
	f, err := s.root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open %s file %s: %w", a, d, err)
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s file %s is not a regular file", ErrLayout, a, d)
	}
	return f, nil
}

// mismatch handles a file whose content does not match its name. A blob moves to quarantine under the digest of
// the bytes found, so it is never served again (docs/concepts/09-storage-and-cache.md, "On a mismatch").
func (s *Store) mismatch(a Area, want, found Digest) error {
	e := &MismatchError{Area: a, Want: want, Found: found}
	if a == AreaBlobs {
		e.MoveErr = s.moveToQuarantine(want, found)
		e.Quarantined = e.MoveErr == nil
	}
	return e
}

// hashFile hashes r from its current position to EOF and returns the digest and the number of bytes. It stops when
// ctx ends, and waits for lim when lim is not nil.
func hashFile(ctx context.Context, r io.Reader, lim *limiter) (Digest, int64, error) {
	h := sha256.New()
	buf := make([]byte, readBuf)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return Digest{}, total, err
		}
		n, err := r.Read(buf)
		h.Write(buf[:n])
		total += int64(n)
		if lim != nil && n > 0 {
			if werr := lim.wait(ctx, n); werr != nil {
				return Digest{}, total, werr
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Digest{}, total, err
		}
	}
	d, err := DigestFromBytes(h.Sum(nil))
	return d, total, err
}
