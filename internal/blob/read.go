// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// ErrMismatch matches every *MismatchError.
var ErrMismatch = errors.New("content does not match its sha256 name")

// MismatchError reports a stored file whose content no longer has the digest of its name.
type MismatchError struct {
	Area  Area   // where the file was
	Want  Digest // the digest of the name
	Found Digest // the digest of the bytes found
	// Quarantined is true when the file is out of blobs/ and its bytes are in quarantine under Found: moved there,
	// or removed because quarantine held the same file already. It is false for a file that was in quarantine
	// already, and when the move failed; MoveErr then holds the reason.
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
// docs/concepts/09-storage-and-cache.md). It reads at most the bytes that were hashed. A known limit: a process with
// the rights of the service account can still write into the open file after the hash; the threat model leaves such
// an attacker out of scope, and the scrub finds the change.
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
	// A second try covers a blob that was evicted and fetched again while the first hash ran.
	for attempt := 0; ; attempt++ {
		h, err := s.hashOpen(ctx, a, d, nil)
		if err != nil {
			return nil, err
		}
		if h.found == d {
			return &File{f: h.f, sr: io.NewSectionReader(h.f, 0, h.n), digest: d}, nil
		}
		err = s.mismatch(a, d, h)
		_ = h.f.Close()
		if errors.Is(err, errReplaced) && attempt == 0 {
			continue
		}
		if errors.Is(err, errReplaced) {
			return nil, fmt.Errorf("open %s file %s: %w", a, d, err)
		}
		return nil, err
	}
}

// hashed is an open file of an area with the hash of its content. The handle stays open until the file was moved
// or the check is done, so the file cannot be removed and its identity reused in between.
type hashed struct {
	f     *os.File
	fi    fs.FileInfo
	found Digest
	n     int64
}

// hashOpen opens the file of d in an area and hashes its whole content.
func (s *Store) hashOpen(ctx context.Context, a Area, d Digest, lim *limiter) (*hashed, error) {
	f, fi, err := s.openRegular(a, d)
	if err != nil {
		return nil, err
	}
	found, n, err := hashFile(ctx, f, lim)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("check %s file %s: %w", a, d, err)
	}
	return &hashed{f: f, fi: fi, found: found, n: n}, nil
}

// openRegular opens the file of d in an area. Its folder is opened as a root of its own and must not be a link. The
// file must be a regular file, not a link, the same file as the name showed before the open, and pass checkFile.
// The layout has no links, so one is the work of someone else.
func (s *Store) openRegular(a Area, d Digest) (*os.File, fs.FileInfo, error) {
	sr, err := s.openShard(a, d, false)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = sr.Close() }()
	name := d.String()
	li, err := sr.Lstat(name)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s file %s: %w", a, d, err)
	}
	if !li.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %s file %s is not a regular file (%s)", ErrLayout, a, d, li.Mode().Type())
	}
	f, err := sr.Open(name)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s file %s: %w", a, d, err)
	}
	fi, err := f.Stat()
	if err == nil && (!fi.Mode().IsRegular() || !os.SameFile(li, fi)) {
		err = fmt.Errorf("%w: changed while it was opened", ErrLayout)
	}
	if err == nil {
		err = checkFile(fi)
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("open %s file %s: %w", a, d, err)
	}
	return f, fi, nil
}

// mismatch handles a file whose content does not match its name. A blob moves to quarantine under the digest of
// the bytes found, so it is never served again (docs/concepts/09-storage-and-cache.md, "On a mismatch"). It returns
// errReplaced, not a *MismatchError, when the name refers to another file by now.
func (s *Store) mismatch(a Area, want Digest, h *hashed) error {
	e := &MismatchError{Area: a, Want: want, Found: h.found}
	if a == AreaBlobs {
		e.MoveErr = s.moveToQuarantine(want, h)
		if errors.Is(e.MoveErr, errReplaced) {
			return errReplaced
		}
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
