// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package blob owns the storage folder: files named by the sha256 of their content, the write path through a
// temporary file, the hash check before every read, quarantine, eviction, and the scrub. The layout and the rules are
// in docs/concepts/09-storage-and-cache.md. The package takes no file name or path from a caller: every name inside
// the folder is built from a Digest.
package blob

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
)

// ErrInvalidDigest is returned for a digest that is not 32 bytes or not 64 lowercase hex characters.
var ErrInvalidDigest = errors.New("invalid sha256 digest")

// Digest is the sha256 of a file's content. The zero value is not a digest: every function of this package refuses
// it. A Digest can only be built from 32 bytes or from 64 lowercase hex characters, so a name derived from it never
// holds a path separator, a dot, or a device name.
type Digest struct {
	sum [sha256.Size]byte
	ok  bool
}

// DigestFromBytes returns the digest held in b, which must be exactly 32 bytes.
func DigestFromBytes(b []byte) (Digest, error) {
	if len(b) != sha256.Size {
		return Digest{}, fmt.Errorf("%w: %d bytes, want %d", ErrInvalidDigest, len(b), sha256.Size)
	}
	var d Digest
	copy(d.sum[:], b)
	d.ok = true
	return d, nil
}

// ParseDigest parses 64 lowercase hex characters. Uppercase is refused so that one digest has exactly one spelling,
// and so one file name: two names that differ only in case are the same file on Windows and macOS.
func ParseDigest(s string) (Digest, error) {
	if len(s) != 2*sha256.Size {
		return Digest{}, fmt.Errorf("%w: %d characters, want %d", ErrInvalidDigest, len(s), 2*sha256.Size)
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return Digest{}, fmt.Errorf("%w: character %d is not lowercase hex", ErrInvalidDigest, i+1)
		}
	}
	var d Digest
	if _, err := hex.Decode(d.sum[:], []byte(s)); err != nil {
		return Digest{}, fmt.Errorf("%w: %w", ErrInvalidDigest, err)
	}
	d.ok = true
	return d, nil
}

// String returns the 64 lowercase hex characters, or an empty string for the zero value.
func (d Digest) String() string {
	if !d.ok {
		return ""
	}
	return hex.EncodeToString(d.sum[:])
}

// Bytes returns the 32 bytes of the digest, or nil for the zero value.
func (d Digest) Bytes() []byte {
	if !d.ok {
		return nil
	}
	return append([]byte(nil), d.sum[:]...)
}

// IsZero reports whether d is the zero value, which is not a digest.
func (d Digest) IsZero() bool {
	return !d.ok
}

// The folders of the layout, relative to the storage folder (docs/concepts/09-storage-and-cache.md).
var (
	dirBlobs      = filepath.Join("blobs", "sha256")
	dirQuarantine = filepath.Join("quarantine", "sha256")
	dirTmp        = "tmp"
)

// Area is a part of the storage folder that holds files by digest.
type Area int

// The two areas. A read for a serve uses only AreaBlobs.
const (
	AreaBlobs Area = iota + 1
	AreaQuarantine
)

// String names the area by its folder.
func (a Area) String() string {
	switch a {
	case AreaBlobs:
		return "blobs"
	case AreaQuarantine:
		return "quarantine"
	}
	return fmt.Sprintf("area(%d)", int(a))
}

// dir returns the folder of the area. A value outside the two areas maps to no folder.
func (a Area) dir() (string, bool) {
	switch a {
	case AreaBlobs:
		return dirBlobs, true
	case AreaQuarantine:
		return dirQuarantine, true
	}
	return "", false
}

// shardOf returns the folder of d in the area, named by the first two hex characters.
func shardOf(a Area, d Digest) (string, error) {
	if !d.ok {
		return "", fmt.Errorf("%w: zero value", ErrInvalidDigest)
	}
	base, ok := a.dir()
	if !ok {
		return "", fmt.Errorf("unknown storage area %d", int(a))
	}
	return filepath.Join(base, d.String()[:2]), nil
}

// pathOf returns the name of d in the area, relative to the storage folder.
func pathOf(a Area, d Digest) (string, error) {
	shard, err := shardOf(a, d)
	if err != nil {
		return "", err
	}
	return filepath.Join(shard, d.String()), nil
}
