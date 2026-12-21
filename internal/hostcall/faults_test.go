// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// faultConn is a connection whose deadlines and writes fail on demand. Its answer is read from a buffer.
type faultConn struct {
	answer                      bytes.Buffer
	writeDeadline, readDeadline error
	write                       error
}

func (c *faultConn) Read(p []byte) (int, error) { return c.answer.Read(p) }
func (c *faultConn) Write(p []byte) (int, error) {
	if c.write != nil {
		return 0, c.write
	}
	return len(p), nil
}
func (*faultConn) Close() error                       { return nil }
func (c *faultConn) SetReadDeadline(time.Time) error  { return c.readDeadline }
func (c *faultConn) SetWriteDeadline(time.Time) error { return c.writeDeadline }

// TestExchangeConnectionFaults checks that every failure of the connection ends the call with ExitFail and an
// error, and never with the exit code of an answer that did not arrive.
func TestExchangeConnectionFaults(t *testing.T) {
	deadline := errors.New("the deadline cannot be set")
	refused := errors.New("the item is refused")
	req := Request{Protocol: Protocol, Version: "v", Call: CallStatus}
	item := Frame{Frame: FrameItem, Item: json.RawMessage(`{"node":"n1"}`)}
	for _, c := range []struct {
		name  string
		conn  func() *faultConn
		item  error
		want  error
		wants string
	}{
		{"write deadline", func() *faultConn { return &faultConn{writeDeadline: deadline} }, nil, deadline, ""},
		// The server closed its end and the read of its early answer cannot be bounded: no answer is trusted.
		{"early answer without a deadline", func() *faultConn {
			return &faultConn{write: syscall.EPIPE, readDeadline: deadline}
		}, nil, nil, "cannot send the call"},
		{"read deadline", func() *faultConn { return &faultConn{readDeadline: deadline} }, nil, deadline, ""},
		{"item refused", func() *faultConn {
			c := &faultConn{}
			if err := WriteFrame(&c.answer, item, MaxAnswer); err != nil {
				t.Fatal(err)
			}
			return c
		}, refused, refused, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			exit, err := exchange(context.Background(), c.conn(), req, func(json.RawMessage) error { return c.item })
			if exit != ExitFail || err == nil || (c.want != nil && !errors.Is(err, c.want)) ||
				!strings.Contains(err.Error(), c.wants) {
				t.Errorf("exchange = %d, %v; want ExitFail and %v %q", exit, err, c.want, c.wants)
			}
		})
	}
}

func TestAnswerError(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		name string
		ctx  context.Context
		err  error
		want string
	}{
		{"canceled", ended, os.ErrDeadlineExceeded, context.Canceled.Error()},
		{"silent server", context.Background(), os.ErrDeadlineExceeded, "mirror sent nothing for 30s"},
		{"closed", context.Background(), errors.New("x"), "cannot read the answer: x"},
	} {
		if got := answerError(c.ctx, c.err); got == nil || !strings.Contains(got.Error(), c.want) {
			t.Errorf("%s: answerError = %v, want %q", c.name, got, c.want)
		}
	}
}

// TestJSONReasonHidesValues checks the fallback of jsonReason: a reason it does not know, or a field name too long
// to be one of the protocol, is not repeated, because it may carry a value of the request.
func TestJSONReasonHidesValues(t *testing.T) {
	long := "unknown field " + strings.Repeat("p", 70)
	for _, err := range []error{errors.New("some other failure with hunter2"), errors.New(long)} {
		if got := jsonReason(err); got != "broken JSON" {
			t.Errorf("jsonReason(%q) = %q, want broken JSON", err, got)
		}
	}
}
