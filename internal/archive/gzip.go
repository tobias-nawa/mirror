// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"compress/gzip"
	"context"
	"io"
)

// NewGzipReader returns a reader of the decompressed gzip stream r. It reads every member of a stream with several
// members (RFC 1952, section 2.2) and counts them together: MaxInputSize holds on the compressed bytes, MaxTotalSize
// on the decompressed bytes of all members, and MaxDuration from this call on. MaxEntries and MaxEntrySize do not
// apply. The reader checks the CRC-32 and the size in the trailer of each member.
//
// An error, from this call or from Read, is a *LimitError, a *RuleError, or an error that wraps an error of ctx or
// of r. After an error, the caller must not use what it read.
func NewGzipReader(ctx context.Context, r io.Reader, lim Limits) (io.Reader, error) {
	m, err := newMeter(ctx, lim)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(&inputReader{m: m, r: r})
	if err != nil {
		return nil, m.wrap("", err)
	}
	return &entryReader{m: m, r: zr, max: lim.MaxTotalSize}, nil
}
