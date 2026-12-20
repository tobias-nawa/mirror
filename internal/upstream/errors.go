// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"errors"
	"fmt"
	"io"
)

// ErrUnknownLength means the upstream answered with a success whose body has no length and is not chunked. Do
// refuses such a response with a *RefusedError that wraps it, so a caller can name the cause to the operator.
var ErrUnknownLength = errors.New("the upstream response has no length and is not chunked, " +
	"so a cut connection would look like its end")

// RefusedError is returned when the client refuses a request, a redirect, or a connection because a rule of the
// upstream client forbids it. A refusal is not retried.
type RefusedError struct {
	Reason string
	// cause is a sentinel error of this package that names the rule, or nil.
	cause error
}

func (e *RefusedError) Error() string {
	return "upstream request refused: " + e.Reason
}

// Unwrap returns the sentinel error that names the rule, such as ErrUnknownLength, or nil.
func (e *RefusedError) Unwrap() error { return e.cause }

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
