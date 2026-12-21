// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"
)

// Passing is a verified temp file that is served without being stored, when the cache limits cannot be met
// (docs/concepts/09-storage-and-cache.md, "When the limits cannot be met"). Every request that waited for the
// download opens a File of it; the temp file is removed once Close was called and every File is closed.
type Passing struct {
	// remove closes and removes the temp file.
	remove func() error
	r      io.ReaderAt
	digest Digest
	size   int64

	mu     sync.Mutex
	refs   int
	closed bool
}

// Pass turns a filled temp file into a Passing, which owns the file from then on: a Discard of the Temp does nothing.
// want is the digest the caller verified, as for Commit; Pass refuses a zero or different value and removes the temp
// file. It hashes the temp file once more, as Store.Open hashes a stored blob before a serve (rule 1 of AGENTS.md):
// the bytes it serves are the bytes it hashed. The temp file stays in tmp/, where the next start removes it after a
// crash.
func (t *Temp) Pass(want Digest) (*Passing, error) {
	if t.closed || !t.filled {
		return nil, ErrTempState
	}
	if want.IsZero() || want != t.digest {
		_ = t.Discard()
		return nil, fmt.Errorf("%w: computed %s, caller verified %q", ErrDigest, t.digest, want.String())
	}
	r, err := t.Reader()
	if err != nil {
		return nil, err
	}
	if err := sameContent(r, want); err != nil {
		_ = t.Discard()
		return nil, err
	}
	f, root, name := t.f, t.s.tmp, t.name
	t.closed = true
	remove := func() error { return errors.Join(f.Close(), root.Remove(name)) }
	return &Passing{remove: remove, r: r, digest: t.digest, size: t.size, refs: 1}, nil
}

// Open returns a File of the content. It fails once the Passing was closed and every File of it is closed.
func (p *Passing) Open() (*File, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.refs == 0 {
		return nil, errors.New("open a passing file: it was removed")
	}
	p.refs++
	var once sync.Once
	release := func() { once.Do(p.release) }
	return &File{sr: io.NewSectionReader(p.r, 0, p.size), digest: p.digest, release: release, passing: true}, nil
}

// Close gives up the reference of the downloader: the temp file goes when the last File of it is closed. A second
// Close does nothing.
func (p *Passing) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()
	p.release()
}

// release drops one reference and removes the temp file with the last one.
func (p *Passing) release() {
	p.mu.Lock()
	p.refs--
	last := p.refs == 0
	p.mu.Unlock()
	if last {
		_ = p.remove()
	}
}

// sameContent hashes the whole content of r and compares it with want.
func sameContent(r *io.SectionReader, want Digest) error {
	h := sha256.New()
	if _, err := io.CopyBuffer(h, r, make([]byte, readBuf)); err != nil {
		return fmt.Errorf("read temp file: %w", err)
	}
	got, err := DigestFromBytes(h.Sum(nil))
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%w: the temp file changed after the download, found %s", ErrDigest, got)
	}
	return nil
}
