// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"sync"
)

// Errors of an encrypted blob that does not open. Neither names a byte of the key or of the content.
var (
	// errUnsealed means a chunk did not open: it was changed, cut, moved, or taken from another file, or the file
	// was encrypted with another key.
	errUnsealed = errors.New("an encrypted chunk does not open with the key of this store")
	// errSealFormat means the file starts like an encrypted blob and breaks the format.
	errSealFormat = errors.New("the file breaks the format of an encrypted blob")
	// errSealChanged means an encrypted blob that passed its check did not open when it was read again.
	errSealChanged = errors.New("encrypted blob changed after its check")
)

// sealCheck reads a stored file as a stream, in one pass with the sha256 of the bytes on disk, and decrypts and
// hashes it when it is in the format of an encrypted blob. It never stops the pass: the first failure is kept in
// err, and the raw hash goes on. A file that does not start with the magic is not encrypted, and sealCheck ignores
// it; the hash of its bytes decides alone.
type sealCheck struct {
	key    *Key
	head   []byte
	plain  bool // the file does not start with the magic
	aead   cipher.AEAD
	params *chunkParams
	pend   []byte
	out    []byte
	index  uint64
	hash   hash.Hash
	size   int64
	err    error
}

func newSealCheck(k *Key) *sealCheck {
	return &sealCheck{key: k, head: make([]byte, 0, headerSize), hash: sha256.New()}
}

// format reports whether the file starts with the magic of an encrypted blob.
func (c *sealCheck) format() bool {
	return !c.plain && len(c.head) >= len(sealMagic)
}

func (c *sealCheck) write(p []byte) {
	if c.plain || c.err != nil {
		return
	}
	if len(c.head) < headerSize {
		m := min(headerSize-len(c.head), len(p))
		c.head = append(c.head, p[:m]...)
		p = p[m:]
		if !c.readHead() {
			return
		}
	}
	for len(p) > 0 && c.err == nil {
		// A full chunk is opened only when the next byte arrives: until then it may be the last one.
		if len(c.pend) == sealedChunk {
			c.open(false)
			continue
		}
		m := min(sealedChunk-len(c.pend), len(p))
		c.pend = append(c.pend, p[:m]...)
		p = p[m:]
	}
}

// readHead checks the header once enough bytes arrived. It reports whether the chunks can be read.
func (c *sealCheck) readHead() bool {
	if len(c.head) >= len(sealMagic) && !bytes.Equal(c.head[:len(sealMagic)], []byte(sealMagic)) {
		c.plain = true
		return false
	}
	if len(c.head) < headerSize {
		return false
	}
	if v := c.head[len(sealMagic)]; v != sealVersion {
		c.err = fmt.Errorf("%w: version %d, this mirror knows version %d", errSealFormat, v, sealVersion)
		return false
	}
	if c.key == nil {
		c.err = ErrNoKey
		return false
	}
	aead, err := fileAEAD(c.key, c.head[len(sealMagic)+1:])
	if err != nil {
		c.err = err
		return false
	}
	c.aead, c.params = aead, newChunkParams(c.head)
	c.pend, c.out = make([]byte, 0, sealedChunk), make([]byte, 0, chunkSize)
	return true
}

func (c *sealCheck) open(last bool) {
	if c.index >= maxChunks {
		c.err = errTooManyChunks
		return
	}
	c.params.set(c.index, last)
	out, err := c.aead.Open(c.out[:0], c.params.nonce[:], c.pend, c.params.aad[:])
	if err != nil {
		c.err = fmt.Errorf("chunk %d: %w", c.index, errUnsealed)
		return
	}
	if last && len(out) == 0 && c.index > 0 {
		// The writer seals an empty last chunk only for an empty file.
		c.err = fmt.Errorf("%w: empty last chunk %d", errSealFormat, c.index)
		return
	}
	c.hash.Write(out)
	c.size += int64(len(out))
	c.out, c.pend = out, c.pend[:0]
	c.index++
}

// finish opens the last chunk. It returns the digest and the size of the plain content, or the first failure.
func (c *sealCheck) finish() (Digest, int64, error) {
	switch {
	case !c.format():
		return Digest{}, 0, errSealFormat
	case c.err != nil:
		return Digest{}, 0, c.err
	case c.aead == nil:
		return Digest{}, 0, fmt.Errorf("%w: the header is cut", errSealFormat)
	}
	c.open(true)
	if c.err != nil {
		return Digest{}, 0, c.err
	}
	d, err := DigestFromBytes(c.hash.Sum(nil))
	return d, c.size, err
}

// sealedReader reads the plain content of an encrypted blob that passed its check, at any offset. Each chunk is
// opened again when it is read, so a byte that changed on disk after the check is never returned: the chunk fails,
// and ReadAt returns errSealChanged. It keeps the last opened chunk, so a reader that reads in steps smaller than a
// chunk opens each chunk once. It is safe for concurrent use, as io.ReaderAt asks.
type sealedReader struct {
	r      io.ReaderAt
	aead   cipher.AEAD
	params *chunkParams
	size   int64
	chunks int64

	mu     sync.Mutex
	cur    int64
	plain  []byte
	sealed []byte
}

// newSealedReader reads the file r, whose header and key gave aead, with size bytes of plain content.
func newSealedReader(r io.ReaderAt, aead cipher.AEAD, header []byte, size int64) *sealedReader {
	chunks := max(1, (size+chunkSize-1)/chunkSize)
	return &sealedReader{r: r, aead: aead, params: newChunkParams(header), size: size, chunks: chunks, cur: -1,
		plain: make([]byte, 0, chunkSize), sealed: make([]byte, sealedChunk)}
}

// ReadAt reads plain content at off.
func (s *sealedReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("read encrypted blob: negative offset %d", off)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for n < len(p) {
		if off >= s.size {
			return n, io.EOF
		}
		i := off / chunkSize
		if err := s.load(i); err != nil {
			return n, err
		}
		m := copy(p[n:], s.plain[off-i*chunkSize:])
		n += m
		off += int64(m)
	}
	return n, nil
}

// load opens chunk i into s.plain.
func (s *sealedReader) load(i int64) error {
	if s.cur == i {
		return nil
	}
	s.cur = -1
	want := min(chunkSize, s.size-i*chunkSize)
	buf := s.sealed[:want+tagSize]
	if n, err := s.r.ReadAt(buf, int64(headerSize)+i*sealedChunk); n != len(buf) {
		return fmt.Errorf("%w: chunk %d is cut: %w", errSealChanged, i, err)
	}
	s.params.set(uint64(i), i == s.chunks-1)
	out, err := s.aead.Open(s.plain[:0], s.params.nonce[:], buf, s.params.aad[:])
	if err != nil {
		return fmt.Errorf("%w: chunk %d does not open", errSealChanged, i)
	}
	s.plain, s.cur = out, i
	return nil
}
