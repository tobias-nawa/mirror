// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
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
	// KeyFailed is true when the file is in the format of an encrypted blob and did not open with the key of this
	// store: it was changed, or it was encrypted with another key. Found is then the digest of the bytes on disk.
	KeyFailed bool
}

func (e *MismatchError) Error() string {
	msg := fmt.Sprintf("%s file %s does not match its content, found sha256 %s", e.Area, e.Want, e.Found)
	if e.KeyFailed {
		msg += "; it is encrypted and does not open with the key of this store"
	}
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
// an attacker out of scope, and the scrub finds the change. An encrypted blob reads as its plain content, and each
// chunk is authenticated again when it is read (decision 0072), so a change there fails the read.
type File struct {
	f      *os.File
	sr     *io.SectionReader
	digest Digest
	// release ends the hold of a blob on its eviction, or of a passing file on its temp file; nil for a file of
	// quarantine.
	release func()
	// passing is set for the content of a temp file that is served without being stored; f is then nil.
	passing bool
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

// Passing reports whether the content is a temp file that is served without being stored (Temp.Pass).
func (f *File) Passing() bool { return f.passing }

// Close closes the file, and lets eviction remove the blob once no other File of it is open.
func (f *File) Close() error {
	if f.release != nil {
		f.release()
		f.release = nil
	}
	if f.f == nil {
		return nil
	}
	return f.f.Close()
}

// Open opens the blob d for a serve. It hashes the whole file first and returns it only if the hash is d. On a
// mismatch it moves the file to quarantine under the digest of the bytes found and returns a *MismatchError: the
// caller records the blob as absent and fetches it again. A missing blob returns an error that matches fs.ErrNotExist.
func (s *Store) Open(ctx context.Context, d Digest) (*File, error) {
	release := s.hold(d)
	f, err := s.openVerified(ctx, AreaBlobs, d)
	if err != nil {
		release()
		return nil, err
	}
	f.release = release
	return f, nil
}

// Hold keeps Remove from removing the blob d until the returned function runs, once, as an open File does. A
// download takes it before Commit and gives it up when every request that waited opened the blob, so a cleanup run
// in between cannot remove the blob they are about to serve.
func (s *Store) Hold(d Digest) func() { return s.hold(d) }

// hold counts one more open File of the blob d until the returned function runs, once.
func (s *Store) hold(d Digest) func() {
	s.holdMu.Lock()
	defer s.holdMu.Unlock()
	if s.held == nil {
		s.held = map[Digest]int{}
	}
	s.held[d]++
	var once sync.Once
	return func() {
		once.Do(func() {
			s.holdMu.Lock()
			defer s.holdMu.Unlock()
			if s.held[d]--; s.held[d] <= 0 {
				delete(s.held, d)
			}
		})
	}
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
			return &File{f: h.f, sr: io.NewSectionReader(h.reader(h.f), 0, h.n), digest: d}, nil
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
//
// found and n are the digest and the size of the content: of the plain bytes when the file opened as an encrypted
// blob, else of the bytes on disk (decision 0072).
type hashed struct {
	f     *os.File
	fi    fs.FileInfo
	found Digest
	n     int64
	// aead and header are set when the file opened as an encrypted blob.
	aead   cipher.AEAD
	header []byte
	// keyFailed is true when the file is in the format of an encrypted blob and did not open.
	keyFailed bool
	// raw and rawN are the digest and the size of the bytes on disk.
	raw  Digest
	rawN int64
	// fault is set when a file in the format could not be checked for a reason of this process, not of the file:
	// the store has no key, or AES-GCM cannot run. Such a file is not the content of its name, and it is not
	// damaged either, so it is refused and stays where it is.
	fault error
}

// reader returns the content that was hashed, read from r, the file: the plain bytes of an encrypted blob, else r.
func (h *hashed) reader(r io.ReaderAt) io.ReaderAt {
	if h.aead != nil {
		return newSealedReader(r, h.aead, h.header, h.n)
	}
	return r
}

// hashOpen opens the file of d in an area and hashes its whole content.
func (s *Store) hashOpen(ctx context.Context, a Area, d Digest, lim *limiter) (*hashed, error) {
	f, fi, err := s.openRegular(a, d)
	if err != nil {
		return nil, err
	}
	h, err := scanFile(ctx, f, s.key, lim)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("check %s file %s: %w", a, d, err)
	}
	h.f, h.fi = f, fi
	// A file whose bytes on disk have the name is that file, also when it opens as an encrypted blob: a public
	// file can hold such bytes. Either view is verified content.
	if h.found != d && h.raw == d {
		h.found, h.n, h.aead, h.header = h.raw, h.rawN, nil, nil
	}
	if h.found != d && h.fault != nil {
		_ = f.Close()
		return nil, fmt.Errorf("check %s file %s: %w", a, d, h.fault)
	}
	return h, nil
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
		err = checkFile(f)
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
	e := &MismatchError{Area: a, Want: want, Found: h.found, KeyFailed: h.keyFailed}
	if a == AreaBlobs {
		e.MoveErr = s.moveToQuarantine(want, h)
		if errors.Is(e.MoveErr, errReplaced) {
			return errReplaced
		}
		e.Quarantined = e.MoveErr == nil
	}
	return e
}

// scanFile reads r from its current position to EOF in one pass. It hashes the bytes, and when they are in the
// format of an encrypted blob it also decrypts and hashes the plain content with k. A file that opens is
// described by its plain content; any other file by its bytes, so a damaged encrypted blob goes to quarantine
// under the hash of what is on disk. It stops when ctx ends, and waits for lim when lim is not nil.
func scanFile(ctx context.Context, r io.Reader, k *Key, lim *limiter) (*hashed, error) {
	raw := sha256.New()
	chk := newSealCheck(k)
	buf := make([]byte, readBuf)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := r.Read(buf)
		raw.Write(buf[:n])
		chk.write(buf[:n])
		total += int64(n)
		if lim != nil && n > 0 {
			if werr := lim.wait(ctx, n); werr != nil {
				return nil, werr
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	// A sha256 sum always has 32 bytes.
	rd, _ := DigestFromBytes(raw.Sum(nil))
	d, n, err := chk.finish()
	if err == nil {
		return &hashed{found: d, n: n, aead: chk.aead, header: chk.head, raw: rd, rawN: total}, nil
	}
	h := &hashed{found: rd, n: total, raw: rd, rawN: total}
	switch {
	case !chk.format():
	case errors.Is(err, ErrNoKey), errors.Is(err, errCipher):
		h.fault = err
	default:
		h.keyFailed = true
	}
	return h, nil
}
