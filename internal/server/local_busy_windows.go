// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package server

import (
	"errors"
	"io"
	"math"
	"time"

	"golang.org/x/sys/windows"
)

// errOverLimit answers a read or the caller on the instance that only gets busy.
var errOverLimit = errors.New("the connection over the limit carries no call")

// busyConn is the 17th instance of the pipe. It writes the answer busy with its own overlapped I/O, not os.File,
// because os.NewFile ties the handle to the I/O completion port of the runtime and closes it when the file is
// collected; this handle must stay open and become the free instance again (pipeAcceptor.reuse).
type busyConn struct {
	a        *pipeAcceptor
	h        windows.Handle
	deadline time.Time
}

func (*busyConn) overLimit() {}

func (*busyConn) Read([]byte) (int, error) { return 0, errOverLimit }

func (*busyConn) Caller() (Peer, error) { return Peer{}, errOverLimit }

func (*busyConn) SetReadDeadline(time.Time) error { return nil }

func (c *busyConn) SetWriteDeadline(t time.Time) error {
	c.deadline = t
	return nil
}

func (c *busyConn) Write(p []byte) (int, error) {
	deadline := c.deadline
	if deadline.IsZero() {
		deadline = time.Now().Add(busyTime)
	}
	n, err := overlapped(c.h, deadline, func(ov *windows.Overlapped) error {
		return windows.WriteFile(c.h, p, nil, ov)
	})
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

// Close waits until the client closed its end, which it does after it read the answer, at most busyTime: a
// disconnect discards the data the client has not read yet (DisconnectNamedPipe). The request the client sent is
// read and dropped. Then the instance becomes the free one.
func (c *busyConn) Close() error {
	deadline := time.Now().Add(busyTime)
	buf := make([]byte, 4096)
	for time.Now().Before(deadline) {
		_, err := overlapped(c.h, deadline, func(ov *windows.Overlapped) error {
			return windows.ReadFile(c.h, buf, nil, ov)
		})
		if err != nil {
			break
		}
	}
	return c.a.reuse(c.h)
}

// overlapped runs one read or write on h with its own event and waits for it until deadline. At the deadline it
// cancels the operation with CancelIoEx and waits until the cancel completed, so neither the OVERLAPPED nor the
// buffer is in use after it returns.
func overlapped(h windows.Handle, deadline time.Time, op func(*windows.Overlapped) error) (int, error) {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(event)
	ov := &windows.Overlapped{HEvent: event}
	err = op(ov)
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		if r, werr := windows.WaitForSingleObject(event, waitMillis(deadline)); werr != nil || r != windows.WAIT_OBJECT_0 {
			_ = windows.CancelIoEx(h, ov)
		}
	}
	var n uint32
	err = windows.GetOverlappedResult(h, ov, &n, true)
	return int(n), err
}

// waitMillis returns the time until deadline in milliseconds for WaitForSingleObject, 0 when it has passed.
func waitMillis(deadline time.Time) uint32 {
	ms := time.Until(deadline).Milliseconds()
	switch {
	case ms <= 0:
		return 0
	case ms >= math.MaxUint32:
		// INFINITE is MaxUint32; a deadline that far ahead still ends.
		return math.MaxUint32 - 1
	}
	return uint32(ms)
}
