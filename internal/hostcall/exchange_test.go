// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"syscall"
	"testing"
	"time"
)

// closedConn is a connection whose server answered and closed its end before the request: a write fails, and the
// answer waits to be read.
type closedConn struct {
	answer bytes.Buffer
}

func (c *closedConn) Read(p []byte) (int, error)     { return c.answer.Read(p) }
func (*closedConn) Write([]byte) (int, error)        { return 0, syscall.EPIPE }
func (*closedConn) Close() error                     { return nil }
func (*closedConn) SetReadDeadline(time.Time) error  { return nil }
func (*closedConn) SetWriteDeadline(time.Time) error { return nil }
func (c *closedConn) frame(t *testing.T, f Frame) *closedConn {
	t.Helper()
	if err := WriteFrame(&c.answer, f, MaxAnswer); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestExchangeReadsBusyAfterAFailedWrite(t *testing.T) {
	none := func(json.RawMessage) error { return nil }
	req := Request{Protocol: Protocol, Version: "v", Call: "status"}
	busy := (&closedConn{}).frame(t, EndFrame(ExitFail, errBusy))
	exit, err := exchange(context.Background(), busy, req, none)
	var e *Error
	if exit != ExitFail || !errors.As(err, &e) || e.Code != CodeBusy {
		t.Errorf("busy before the request = %d, %v", exit, err)
	}

	for name, c := range map[string]*closedConn{
		"no answer":         {},
		"an item":           (&closedConn{}).frame(t, Frame{Frame: FrameItem, Item: json.RawMessage(`{}`)}),
		"end without error": (&closedConn{}).frame(t, EndFrame(ExitOK, nil)),
	} {
		exit, err := exchange(context.Background(), c, req, none)
		if exit != ExitFail || err == nil || !strings.Contains(err.Error(), "cannot send the call") {
			t.Errorf("%s: %d, %v", name, exit, err)
		}
	}
}
