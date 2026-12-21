// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package blob

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The format of an encrypted blob (decision 0072): a header, then the content in chunks of chunkSize bytes, each
// sealed with AES-256-GCM under a key of its own for the file.
//
//	header  = magic (16 bytes) || version (1 byte) || salt (32 bytes)
//	key     = HKDF-SHA256(secret: the key of the store, salt: salt, info: chunkKeyInfo), 32 bytes
//	nonce i = 4 zero bytes || i as uint64, big endian
//	aad i   = header || i as uint64, big endian || 1 for the last chunk, else 0
//	chunk i = GCM seal of the plain bytes of chunk i, with its 16-byte tag
//
// Every chunk but the last holds chunkSize plain bytes. The last holds 1 to chunkSize bytes, or 0 when the file is
// empty and the chunk is the only one.
const (
	sealMagic   = "mirror-blob-aead"
	sealVersion = 1
	saltSize    = 32
	headerSize  = len(sealMagic) + 1 + saltSize
	// chunkSize is 64 KiB: a range request decrypts at most one chunk more than it sends at each end, and the tag
	// adds 16 bytes per chunk, 0.02% of the size.
	chunkSize = 64 << 10
	tagSize   = 16
	// sealedChunk is the size of a full chunk on disk.
	sealedChunk = chunkSize + tagSize
	// maxChunks bounds the chunk index to 2^32, the invocation limit of NIST SP 800-38D, section 8.3. That limit
	// binds only random or non-96-bit IVs; the counter here is deterministic, so the bound is a margin. It allows
	// 256 TiB per file.
	maxChunks = 1 << 32
	// chunkKeyInfo is the HKDF info label of the key of one file (RFC 5869, section 3.2).
	chunkKeyInfo = "mirror blob chunk key v1"
)

// SealedSize returns the size on disk of an encrypted blob with n bytes of content: the header, the content, and a
// tag per chunk. An empty file has one chunk.
func SealedSize(n int64) int64 {
	chunks := max(1, (n+chunkSize-1)/chunkSize)
	return int64(headerSize) + n + chunks*tagSize
}

// ErrNoKey means the store was opened without the key of encrypted blobs, so it cannot store one.
var ErrNoKey = errors.New("the storage folder was opened without the key of encrypted blobs")

// errTooManyChunks means a file grew past maxChunks chunks.
var errTooManyChunks = errors.New("file is larger than an encrypted blob can be")

// fileAEAD returns AES-256-GCM under the key of the file whose header holds salt. The key of the store goes only
// into HKDF, and each file gets a key of its own from a fresh random salt, so a nonce from the chunk counter is
// never used twice under one key (NIST SP 800-38D, section 8.2.1, deterministic construction).
func fileAEAD(k *Key, salt []byte) (cipher.AEAD, error) {
	// hkdf.Key fails only for a length over 255 hash sizes (RFC 5869, section 2.3), and aes.NewCipher only for a
	// key that is not 16, 24, or 32 bytes.
	key, _ := hkdf.Key(sha256.New, k.b[:], salt, chunkKeyInfo, 32)
	defer clear(key)
	block, _ := aes.NewCipher(key)
	aead, err := newGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errCipher, err)
	}
	return aead, nil
}

// newGCM is cipher.NewGCM. It fails only in the FIPS 140-only mode of Go (GODEBUG=fips140=only), which refuses a
// nonce that the caller chooses; tests replace it to run that case.
var newGCM = cipher.NewGCM

// errCipher means AES-GCM cannot run in this process. It is a fault of the process, never of a file: no blob goes
// to quarantine for it.
var errCipher = errors.New("AES-GCM with a nonce from a counter is not available; mirror cannot run in the FIPS " +
	"140-only mode of Go (GODEBUG=fips140=only)")

// chunkParams holds the nonce and the associated data of one file, rewritten for each chunk.
type chunkParams struct {
	nonce [12]byte
	aad   [headerSize + 9]byte
}

func newChunkParams(header []byte) *chunkParams {
	p := &chunkParams{}
	copy(p.aad[:], header)
	return p
}

// set writes the index and the last-chunk flag into the nonce and the associated data.
func (p *chunkParams) set(i uint64, last bool) {
	binary.BigEndian.PutUint64(p.nonce[4:], i)
	binary.BigEndian.PutUint64(p.aad[headerSize:], i)
	p.aad[headerSize+8] = 0
	if last {
		p.aad[headerSize+8] = 1
	}
}

// sealWriter encrypts what is written to it into w in the format above. Close seals the last chunk and must be
// called once at the end. A chunk is sealed only when the next byte arrives, so the last chunk is known at Close.
type sealWriter struct {
	w      io.Writer
	aead   cipher.AEAD
	header []byte
	params *chunkParams
	buf    []byte
	out    []byte
	index  uint64
	err    error
}

// newSealWriter writes the header of a new encrypted file with a fresh random salt to w.
func newSealWriter(w io.Writer, k *Key) (*sealWriter, error) {
	header := make([]byte, headerSize)
	copy(header, sealMagic)
	header[len(sealMagic)] = sealVersion
	// crypto/rand.Read never returns an error (https://pkg.go.dev/crypto/rand#Read).
	_, _ = rand.Read(header[len(sealMagic)+1:])
	aead, err := fileAEAD(k, header[len(sealMagic)+1:])
	if err != nil {
		return nil, err
	}
	s := &sealWriter{w: w, aead: aead, header: header, params: newChunkParams(header),
		buf: make([]byte, 0, chunkSize), out: make([]byte, 0, sealedChunk)}
	if _, err := w.Write(header); err != nil {
		return nil, err
	}
	return s, nil
}

// Write buffers p and seals each full chunk once more bytes follow it.
func (s *sealWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if s.err != nil {
			return n - len(p), s.err
		}
		if len(s.buf) == chunkSize {
			s.err = s.seal(false)
			continue
		}
		m := min(chunkSize-len(s.buf), len(p))
		s.buf = append(s.buf, p[:m]...)
		p = p[m:]
	}
	return n, s.err
}

// Close seals the last chunk.
func (s *sealWriter) Close() error {
	if s.err != nil {
		return s.err
	}
	if err := s.seal(true); err != nil {
		s.err = err
		return err
	}
	s.err = errSealDone
	return nil
}

// errSealDone is the state of a sealWriter after Close: one more chunk would be a second last chunk.
var errSealDone = errors.New("encrypted blob is complete")

func (s *sealWriter) seal(last bool) error {
	if s.index >= maxChunks {
		return errTooManyChunks
	}
	s.params.set(s.index, last)
	s.out = s.aead.Seal(s.out[:0], s.params.nonce[:], s.buf, s.params.aad[:])
	if _, err := s.w.Write(s.out); err != nil {
		return err
	}
	s.buf = s.buf[:0]
	s.index++
	return nil
}
