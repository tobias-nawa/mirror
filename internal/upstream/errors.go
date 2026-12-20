// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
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
// the limit from a longer one. A read after the context of its request ended, or after end, the end of the
// whole-request limit, fails and returns no bytes (see late).
type limitedBody struct {
	ctx   context.Context
	rc    io.ReadCloser
	left  int64
	limit int64
	end   time.Time
	err   error
}

func newLimitedBody(ctx context.Context, rc io.ReadCloser, limit int64, end time.Time) *limitedBody {
	return &limitedBody{ctx: ctx, rc: rc, left: limit, limit: limit, end: end}
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	n, err := b.read(p)
	if err != nil && err != io.EOF {
		return n, err
	}
	// The check runs on every read, not only at the end: a caller that stops before the end, such as a JSON decoder,
	// would not see the error otherwise. The read returns no bytes, because io.ReadFull drops an error that comes
	// with the bytes it asked for.
	if lateErr := b.late(); lateErr != nil {
		b.err = lateErr
		return 0, lateErr
	}
	return n, err
}

// late returns an error when the time limits of the request of the body have passed. net/http ends a request at its
// limit by closing the connection, and crypto/tls first sends close_notify (Conn.Close in
// https://go.dev/src/crypto/tls/conn.go). A server that takes that as the end of the request can still finish a
// chunked body, and when the end arrives before the socket closes, net/http reports a clean end after the limit
// (issue #197). net/http also reports a clean end for a body that it had read before the limit and the caller reads
// after it.
func (b *limitedBody) late() error {
	if err := b.ctx.Err(); err != nil {
		return fmt.Errorf("upstream response ended after the context of its request ended: %w", err)
	}
	if time.Now().After(b.end) {
		return fmt.Errorf("upstream response ended after the time limit of the request: %w", context.DeadlineExceeded)
	}
	return nil
}

func (b *limitedBody) read(p []byte) (int, error) {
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
