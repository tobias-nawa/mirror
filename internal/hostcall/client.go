// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// The names in the socket folder.
const (
	// SocketName is the Unix domain socket on Linux and macOS.
	SocketName = "mirror.sock"
	// PipeFile holds the name of the named pipe on Windows.
	PipeFile = "pipe"
)

// The time limits of a call (docs/concepts/11-host-operation.md, Calls on the socket).
const (
	// RequestTime bounds the time from the connect to the end of the request.
	RequestTime = 5 * time.Second
	// Heartbeat is the longest pause between two answer frames while a call runs.
	Heartbeat = 5 * time.Second
	// AnswerTime is how long a client waits for the next frame, and how long the server waits for a client that
	// does not read.
	AnswerTime = 30 * time.Second
)

// Client calls the running mirror on the local socket. A Client is used for one call or many, one connection each.
type Client struct {
	// Dir is the socket folder: host.socket_dir, or the default folder below the working directory.
	Dir string
	// Configured is true when the config file sets host.socket_dir; the default folder is trusted under a narrower
	// rule.
	Configured bool
	// Group is host.group, Service is host.service.
	Group, Service string
	// Version is the version of this binary, "<version> (<commit>)". The server refuses another one.
	Version string
}

// conn is a connection with deadlines: a net.Conn on Linux and macOS, an *os.File on Windows.
type conn interface {
	io.ReadWriteCloser
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// NotRunningError says that no process answers on the socket. The command changed nothing.
type NotRunningError struct{ Path string }

func (e *NotRunningError) Error() string {
	return fmt.Sprintf("mirror is not running: no answer on %s. Start it with the service manager or mirror serve.",
		e.Path)
}

// AccessError says that the caller may not open the socket folder or the socket.
type AccessError struct{ Path, Group string }

func (e *AccessError) Error() string {
	if e.Group == "" {
		return fmt.Sprintf("cannot open %s: permission denied. Run the command as the account of the service, "+
			"or set host.group.", e.Path)
	}
	return fmt.Sprintf("cannot open %s: permission denied. Ask for membership in the group %s, then log in again: "+
		"a new group counts from the next login.", e.Path, e.Group)
}

// RefusedError says that the socket failed a check of "Which socket the client trusts". Nothing was sent.
type RefusedError struct{ Path, Reason, Fix string }

func (e *RefusedError) Error() string {
	return fmt.Sprintf("refused %s: %s. %s", e.Path, e.Reason, e.Fix)
}

// errBusy is the answer when every instance of the pipe is in use, the same as the code busy.
var errBusy = &Error{Code: CodeBusy, Message: "mirror is busy, try again"}

// Exit returns the exit code of a command for an error of Call.
func Exit(err error) int {
	var nr *NotRunningError
	var e *Error
	switch {
	case err == nil:
		return ExitOK
	case errors.As(err, &nr):
		return ExitNotRunning
	case errors.As(err, &e):
		return e.Exit()
	}
	return ExitFail
}

// Call sends one call and hands each item to item. It returns the exit code of the end frame, which is ExitOK or
// ExitAttention for a call that did what was asked. An error of the server is an *Error; an error before anything
// was sent is a *NotRunningError, an *AccessError, or a *RefusedError.
func (c *Client) Call(ctx context.Context, call string, args any, confirmed bool,
	item func(json.RawMessage) error) (int, error) {
	req := Request{Protocol: Protocol, Version: c.Version, Call: call, Confirmed: confirmed}
	if args != nil {
		raw, err := json.Marshal(args)
		if err != nil {
			return ExitFail, err
		}
		req.Args = raw
	}
	cn, err := c.open(ctx)
	if err != nil {
		return ExitFail, err
	}
	defer cn.Close()
	return exchange(ctx, cn, req, item)
}

// exchange sends req on cn and reads the answer.
func exchange(ctx context.Context, cn conn, req Request, item func(json.RawMessage) error) (int, error) {
	stop := context.AfterFunc(ctx, func() {
		_ = cn.SetReadDeadline(time.Unix(1, 0))
		_ = cn.SetWriteDeadline(time.Unix(1, 0))
	})
	defer stop()
	if err := cn.SetWriteDeadline(time.Now().Add(RequestTime)); err != nil {
		return ExitFail, err
	}
	if err := WriteFrame(cn, req, MaxRequest); err != nil {
		if e := earlyEnd(cn); e != nil {
			return e.Exit(), e
		}
		return ExitFail, fmt.Errorf("cannot send the call: %w", err)
	}
	return readAnswer(ctx, cn, item)
}

// earlyWait bounds the read of an answer after a failed write: the server has closed its end already.
const earlyWait = time.Second

// earlyEnd returns the error of an end frame that the server sent before the request arrived, or nil. Over the limit
// of calls the server answers busy and closes the connection without reading the request, so the write of the
// request can fail with a broken pipe while the answer waits to be read.
func earlyEnd(cn conn) *Error {
	if err := cn.SetReadDeadline(time.Now().Add(earlyWait)); err != nil {
		return nil
	}
	body, err := ReadFrame(cn, MaxAnswer)
	if err != nil {
		return nil
	}
	f, err := decodeFrame(body)
	if err != nil || f.Frame != FrameEnd {
		return nil
	}
	return f.Error
}

// readAnswer reads frames until the end frame.
func readAnswer(ctx context.Context, cn conn, item func(json.RawMessage) error) (int, error) {
	for {
		if err := cn.SetReadDeadline(time.Now().Add(AnswerTime)); err != nil {
			return ExitFail, err
		}
		body, err := ReadFrame(cn, MaxAnswer)
		if err != nil {
			return ExitFail, answerError(ctx, err)
		}
		f, err := decodeFrame(body)
		if err != nil {
			return ExitFail, err
		}
		switch f.Frame {
		case FrameItem:
			if err := item(f.Item); err != nil {
				return ExitFail, err
			}
		case FrameEnd:
			if f.Error != nil {
				return f.Error.Exit(), f.Error
			}
			return *f.Exit, nil
		}
	}
}

func answerError(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, os.ErrDeadlineExceeded):
		return fmt.Errorf("mirror sent nothing for %v; see the log of the server", AnswerTime)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("mirror closed the connection before the end of the answer; see the log of the server")
	}
	return fmt.Errorf("cannot read the answer: %w", err)
}

// decodeFrame decodes an answer frame strictly and checks that it has the fields of its kind.
func decodeFrame(body []byte) (Frame, error) {
	var f Frame
	if err := Strict(body, &f); err != nil {
		return Frame{}, fmt.Errorf("mirror sent a frame that is not valid: %s", jsonReason(err))
	}
	ok := false
	switch f.Frame {
	case FrameItem:
		// A JSON null leaves Item as the text null, which would read as an empty item.
		ok = len(f.Item) > 0 && string(f.Item) != "null"
	case FrameProgress:
		ok = f.Done != nil && f.Total != nil
	case FrameEnd:
		ok = f.Exit != nil && (f.Error == nil || f.Error.Code != "")
	}
	if !ok {
		return Frame{}, errors.New("mirror sent a frame that is not valid: a kind or a field is missing")
	}
	return f, nil
}
