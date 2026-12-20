// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package hostapi is the server side of the local socket: it reads one request, names the operating system account
// of the caller, runs the call, and writes the answer (docs/concepts/11-host-operation.md, Calls on the socket). It
// holds no logic of its own: each call runs one operation with the operator of the host as the caller.
package hostapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// Conn is one connection of the local socket.
type Conn interface {
	io.ReadWriter
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
	// Caller returns the account of the caller from the kernel. It is called after the request was read.
	Caller() (hostcall.Caller, error)
}

// Request is what a call gets: the account of the caller, the arguments, and the confirmation.
type Request struct {
	Caller hostcall.Caller
	// Args are decoded with hostcall.DecodeArgs. They may hold a password: never log them.
	Args      json.RawMessage
	Confirmed bool
}

// Call is one call of the local socket.
type Call struct {
	// Confirm marks a call that destroys something or stops serving: it runs only with confirmed true.
	Confirm bool
	// Run runs the call and returns the exit code of the end frame, ExitOK or ExitAttention. A call that changes
	// agreed state or the node writes its audit log entry in the transaction of the change, with the actor
	// audit.Local(caller name, caller id) and the notes uid or sid and pid.
	Run func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error)
}

// Handler serves the calls of the local socket.
type Handler struct {
	// Version is the version of the server, "<version> (<commit>)". A request of another version is refused.
	Version string
	Calls   map[string]Call
	// Log nil means slog.Default().
	Log *slog.Logger
}

func (h *Handler) log() *slog.Logger {
	if h.Log == nil {
		return slog.Default()
	}
	return h.Log
}

// Busy answers a connect over the limit of calls with the code busy.
func (h *Handler) Busy(c Conn) {
	_ = hostcall.WriteFrame(c, hostcall.EndFrame(hostcall.ExitFail, &hostcall.Error{Code: hostcall.CodeBusy,
		Message: "mirror is busy, try again"}), hostcall.MaxAnswer)
}

// ServeLocal serves one call on c.
func (h *Handler) ServeLocal(ctx context.Context, c Conn) {
	out := &Out{c: c}
	name, caller, exit, cerr := h.serve(ctx, c, out)
	result := "ok"
	if cerr != nil {
		result = cerr.Code
		exit = cerr.Exit()
	}
	if err := out.end(exit, cerr); err != nil && !errors.Is(err, errBroken) {
		result += ", the answer was not sent"
	}
	// The log names the call, the account, and the result, never the arguments or an item, which may hold a
	// secret. name is one of the fixed names of Calls, or "unknown".
	h.log().Info("local call", "call", name, "account", account(caller), "pid", caller.PID, "result", result)
}

// serve reads and checks the request, then runs the call. It returns the name of the call for the log.
func (h *Handler) serve(ctx context.Context, c Conn, out *Out) (string, hostcall.Caller, int, *hostcall.Error) {
	if err := c.SetReadDeadline(time.Now().Add(hostcall.RequestTime)); err != nil {
		return "unknown", hostcall.Caller{}, 0, internal()
	}
	body, err := hostcall.ReadFrame(c, hostcall.MaxRequest)
	if err != nil {
		return "unknown", hostcall.Caller{}, 0, readError(err)
	}
	req, cerr := hostcall.DecodeRequest(body, h.Version)
	if cerr != nil {
		return "unknown", hostcall.Caller{}, 0, cerr
	}
	caller, err := c.Caller()
	if err != nil {
		return "unknown", hostcall.Caller{}, 0, &hostcall.Error{Code: hostcall.CodeCallerUnknown,
			Message: "mirror cannot read the account of the caller, so nothing runs: " + err.Error()}
	}
	call, ok := h.Calls[req.Call]
	if !ok {
		return "unknown", caller, 0, &hostcall.Error{Code: hostcall.CodeUnknownCall,
			Message: "this mirror has no such call. Use the binary of the service."}
	}
	if call.Confirm && !req.Confirmed {
		return req.Call, caller, 0, &hostcall.Error{Code: hostcall.CodeBadRequest,
			Message: "the call needs a confirmation: answer the question, or pass --yes"}
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		return req.Call, caller, 0, internal()
	}
	stop := out.heartbeat()
	exit, cerr := call.Run(ctx, Request{Caller: caller, Args: req.Args, Confirmed: req.Confirmed}, out)
	stop()
	return req.Call, caller, exit, cerr
}

func readError(err error) *hostcall.Error {
	switch {
	case errors.Is(err, hostcall.ErrFrame):
		return &hostcall.Error{Code: hostcall.CodeBadRequest, Message: err.Error()}
	case errors.Is(err, os.ErrDeadlineExceeded):
		return &hostcall.Error{Code: hostcall.CodeBadRequest, Message: "no request within 5 seconds of the connect"}
	}
	return &hostcall.Error{Code: hostcall.CodeBadRequest, Message: "the request ended early"}
}

func internal() *hostcall.Error {
	return &hostcall.Error{Code: hostcall.CodeInternal, Message: "the call failed; see the log of the server"}
}

// account names the caller for the log: the name, or the id.
func account(c hostcall.Caller) string {
	switch {
	case c.Name != "":
		return c.Name
	case c.ID != "":
		return c.ID
	}
	return "unknown"
}

// heartbeat is the pause between two progress frames of a running call; tests shorten it.
var heartbeat = hostcall.Heartbeat

// errBroken means an earlier write failed, so no further frame is sent.
var errBroken = errors.New("the connection is broken")

// Out writes the answer frames of one call. Its methods are safe for concurrent use.
type Out struct {
	c           Conn
	mu          sync.Mutex
	done, total int64
	err         error
}

// Item sends one item.
func (o *Out) Item(v any) error {
	f, err := hostcall.ItemFrame(v)
	if err != nil {
		return err
	}
	return o.write(f)
}

// Progress sends the progress of a long call. The heartbeat repeats the last one every 5 seconds.
func (o *Out) Progress(done, total int64) error {
	o.mu.Lock()
	o.done, o.total = done, total
	o.mu.Unlock()
	return o.write(hostcall.ProgressFrame(done, total))
}

func (o *Out) end(exit int, err *hostcall.Error) error {
	return o.write(hostcall.EndFrame(exit, err))
}

// write sends one frame. A client that does not read for 30 seconds loses the connection.
func (o *Out) write(f hostcall.Frame) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return errBroken
	}
	if err := o.c.SetWriteDeadline(time.Now().Add(hostcall.AnswerTime)); err != nil {
		o.err = err
		return err
	}
	if err := hostcall.WriteFrame(o.c, f, hostcall.MaxAnswer); err != nil {
		o.err = err
		return err
	}
	return nil
}

// heartbeat sends a progress frame every 5 seconds until stop is called, so the client knows the call runs.
func (o *Out) heartbeat() (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(heartbeat)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				o.mu.Lock()
				d, n := o.done, o.total
				o.mu.Unlock()
				_ = o.write(hostcall.ProgressFrame(d, n))
			}
		}
	})
	return func() {
		close(done)
		wg.Wait()
	}
}
