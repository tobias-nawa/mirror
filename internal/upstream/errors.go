// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"fmt"
	"io"
)

// RefusedError is returned when the client refuses a request, a redirect, or a connection because a rule of the
// upstream client forbids it. A refusal is not retried.
type RefusedError struct {
	Reason string
}

func (e *RefusedError) Error() string {
	return "upstream request refused: " + e.Reason
}

func refused(format string, args ...any) error {
	return &RefusedError{Reason: fmt.Sprintf(format, args...)}
}

// TooLargeError is returned when a response body is larger than the size limit of the client.
type TooLargeError struct {
	Limit int64
}

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("upstream response is larger than the limit of %d bytes", e.Limit)
}

// limitedBody stops a response body at the size limit. It reads one byte past the limit to tell a body of exactly
// the limit from a longer one.
type limitedBody struct {
	rc    io.ReadCloser
	left  int64
	limit int64
	err   error
}

func newLimitedBody(rc io.ReadCloser, limit int64) *limitedBody {
	return &limitedBody{rc: rc, left: limit, limit: limit}
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.left <= 0 {
		var probe [1]byte
		n, err := b.rc.Read(probe[:])
		if n > 0 {
			b.err = &TooLargeError{Limit: b.limit}
			return 0, b.err
		}
		return 0, err
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *limitedBody) Close() error {
	return b.rc.Close()
}
