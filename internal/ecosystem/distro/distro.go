// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package distro holds what the adapters of Linux distribution formats share (docs/concepts/06-architecture.md):
// the signed metadata of a repository passes through unchanged, an index of the repository names each package file
// with its checksum, and a file is served only when such an index lists it. The package knows no single format.
//
// The core decompresses an index for the adapter through internal/archive (decision 0021); an adapter asks for it
// through a DecodingFetcher and never imports a decompressor itself.
package distro

import (
	"context"
	"io"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// The encodings of a compressed index, the values GetDecoded takes. The core reads Plain and Gzip; for any other
// encoding it returns an error with the code ecosystem.CodeFormatUnsupported.
const (
	Plain = "plain"
	Gzip  = "gzip"
	Zstd  = "zstd"
	XZ    = "xz"
	Bzip2 = "bzip2"
)

// EncodingOf returns the encoding that the extension of a file name names, and false for an extension of a
// compression format that this package does not know. A name without such an extension is Plain.
func EncodingOf(name string) (string, bool) {
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return Plain, true
	}
	switch name[i:] {
	case ".gz":
		return Gzip, true
	case ".zst":
		return Zstd, true
	case ".xz":
		return XZ, true
	case ".bz2":
		return Bzip2, true
	case ".zck", ".lz4", ".lzma", ".Z":
		return "", false
	}
	return Plain, true
}

// ListLimiter is an adapter that keeps the package lists of its repositories in memory. The node calls
// SetMaxListBytes with types.<type>.max_list_bytes at the start and at every reload.
type ListLimiter interface {
	SetMaxListBytes(n int64)
}

// DecodingFetcher is a Fetcher that also decompresses what it fetches. The core implements it.
type DecodingFetcher interface {
	ecosystem.Fetcher
	// GetDecoded fetches source like Get and returns its content after decompression with encoding. The reader
	// fails with an error of the code ecosystem.CodeSizeLimit when the decompressed content is longer than
	// maxOutput bytes, and with an error of the code ecosystem.CodeFormatUnsupported for an encoding the core does
	// not read. Every read checks the limits of internal/archive.
	GetDecoded(ctx context.Context, source, encoding string, maxOutput int64) (io.ReadCloser, error)
}
