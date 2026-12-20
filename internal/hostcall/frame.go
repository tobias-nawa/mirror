// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package hostcall holds the calls on the local socket between the commands and the running mirror: the wire format,
// which is internal and changes with the binary, and the client that the commands and the terminal UI use
// (docs/concepts/11-host-operation.md, The local socket; decisions 0034 and 0047).
package hostcall

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
)

// Protocol is the number of the format. A request of another number is refused with CodeVersionMismatch.
const Protocol = 1

// The size limits of a frame body (docs/concepts/11-host-operation.md, Calls on the socket).
const (
	MaxRequest = 64 << 10
	MaxAnswer  = 1 << 20
)

// headerSize is the length prefix of a frame: 4 bytes, unsigned, big-endian.
const headerSize = 4

// ErrFrame is the error of a frame that breaks the rules: a length of 0 or over the limit.
var ErrFrame = errors.New("the frame breaks the rules of the local socket")

// ReadFrame reads one frame and returns its body. A length of 0 or over limit is refused before the body is read,
// so a peer cannot make the reader allocate more than limit bytes.
func ReadFrame(r io.Reader, limit int) ([]byte, error) {
	var head [headerSize]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 {
		return nil, fmt.Errorf("%w: a frame of length 0", ErrFrame)
	}
	if limit < 0 || uint64(n) > uint64(limit) {
		return nil, fmt.Errorf("%w: a frame of %d bytes, at most %d", ErrFrame, n, limit)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return body, nil
}

// WriteFrame writes v as one frame of JSON. A body over limit is not written.
func WriteFrame(w io.Writer, v any, limit int) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(body) > limit || len(body) > math.MaxUint32 {
		return fmt.Errorf("%w: a frame of %d bytes, at most %d", ErrFrame, len(body), limit)
	}
	// One write for header and body, so a frame is never half sent by a second writer between the two parts.
	buf := make([]byte, headerSize, headerSize+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	_, err = w.Write(append(buf, body...))
	return err
}
