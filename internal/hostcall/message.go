// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// Exit codes of the commands (docs/concepts/11-host-operation.md, Exit codes).
const (
	ExitOK         = 0
	ExitFail       = 1
	ExitRestart    = 3
	ExitAttention  = 4
	ExitNotRunning = 5
)

// The error codes of an end frame.
const (
	CodeVersionMismatch = "version-mismatch"
	CodeBadRequest      = "bad-request"
	CodeUnknownCall     = "unknown-call"
	CodeCallerUnknown   = "caller-unknown"
	CodeBusy            = "busy"
	CodeInvalid         = "invalid"
	CodeRestartNeeded   = "restart-needed"
	CodeInternal        = "internal"
)

// Error is the error of an end frame: a code of the list above and a message for a person.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// Exit returns the exit code of the command for the error code.
func (e *Error) Exit() int {
	if e.Code == CodeRestartNeeded {
		return ExitRestart
	}
	return ExitFail
}

// Request is the one frame that a client sends.
type Request struct {
	// Protocol and Version keep their names and types in every release: the server reads them first.
	Protocol int    `json:"protocol"`
	Version  string `json:"version"`
	Call     string `json:"call"`
	// Args are the arguments of the call, decoded by the call with DecodeArgs. They may hold a password, so no one
	// logs them.
	Args      json.RawMessage `json:"args,omitempty"`
	Confirmed bool            `json:"confirmed"`
}

// The kinds of answer frames.
const (
	FrameItem     = "item"
	FrameProgress = "progress"
	FrameEnd      = "end"
)

// Frame is one answer frame: zero or more items and progress frames, then one end frame.
type Frame struct {
	Frame string          `json:"frame"`
	Item  json.RawMessage `json:"item,omitempty"`
	Done  *int64          `json:"done,omitempty"`
	Total *int64          `json:"total,omitempty"`
	Exit  *int            `json:"exit,omitempty"`
	Error *Error          `json:"error,omitempty"`
}

// ItemFrame returns an item frame with v as its item.
func ItemFrame(v any) (Frame, error) {
	item, err := json.Marshal(v)
	if err != nil {
		return Frame{}, err
	}
	return Frame{Frame: FrameItem, Item: item}, nil
}

// ProgressFrame returns a progress frame. A call that runs long sends one at least every 5 seconds.
func ProgressFrame(done, total int64) Frame {
	return Frame{Frame: FrameProgress, Done: &done, Total: &total}
}

// EndFrame returns the last frame of an answer. err is nil for a call that did what was asked.
func EndFrame(exit int, err *Error) Frame {
	return Frame{Frame: FrameEnd, Exit: &exit, Error: err}
}

// DecodeRequest reads the body of a request frame in two passes. The first reads only protocol and version, and
// ignores every other field, so a command of another release gets CodeVersionMismatch rather than CodeBadRequest. The
// second decodes the whole request strictly. version is the version of the server, "<version> (<commit>)".
func DecodeRequest(body []byte, version string) (Request, *Error) {
	if !utf8.Valid(body) || !isObject(body) {
		return Request{}, &Error{Code: CodeBadRequest, Message: "the request is not one JSON object in UTF-8"}
	}
	var head struct {
		Protocol int    `json:"protocol"`
		Version  string `json:"version"`
	}
	if err := json.Unmarshal(body, &head); err != nil {
		return Request{}, &Error{Code: CodeBadRequest, Message: "the request is not valid: " + jsonReason(err)}
	}
	if head.Protocol != Protocol || head.Version != version {
		return Request{}, &Error{Code: CodeVersionMismatch, Message: fmt.Sprintf("mirror %s runs, this command is "+
			"%s. Use the binary of the service, or restart the service.", version, quoteIfOdd(head.Version))}
	}
	var req Request
	if err := Strict(body, &req); err != nil {
		return Request{}, &Error{Code: CodeBadRequest, Message: "the request is not valid: " + jsonReason(err)}
	}
	if req.Call == "" {
		return Request{}, &Error{Code: CodeBadRequest, Message: "the request names no call"}
	}
	return req, nil
}

// DecodeArgs decodes the arguments of a call strictly into dst. Missing arguments decode as an empty object.
func DecodeArgs(raw json.RawMessage, dst any) *Error {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	if !isObject(raw) {
		return &Error{Code: CodeBadRequest, Message: "the arguments are not one JSON object"}
	}
	if err := Strict(raw, dst); err != nil {
		return &Error{Code: CodeBadRequest, Message: "the arguments are not valid: " + jsonReason(err)}
	}
	return nil
}

// Strict decodes data into dst and refuses an unknown field, a field of the wrong type, and data after the value.
func Strict(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the object")
	}
	return nil
}

// isObject reports whether data starts with "{" after white space, so null and other values are refused.
func isObject(data []byte) bool {
	t := bytes.TrimLeft(data, " \t\r\n")
	return len(t) > 0 && t[0] == '{'
}

// jsonReason returns the reason of a decoding error without the values of the request, which may hold a password.
func jsonReason(err error) string {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return fmt.Sprintf("broken JSON at byte %d", syn.Offset)
	case errors.As(err, &typ):
		return fmt.Sprintf("the field %q has the wrong type", typ.Field)
	case err.Error() == "data after the object":
		return err.Error()
	}
	var b []byte
	if _, after, ok := bytes.Cut([]byte(err.Error()), []byte("unknown field ")); ok {
		b = after
	}
	if b != nil && len(b) <= 66 {
		return "unknown field " + string(b)
	}
	return "broken JSON"
}

// quoteIfOdd returns a version as it is when it is short printable ASCII, else quoted, so a crafted value cannot
// change the look of the message.
func quoteIfOdd(v string) string {
	if v == "" || len(v) > 100 {
		return fmt.Sprintf("%.100q", v)
	}
	for _, c := range []byte(v) {
		if c < 0x20 || c > 0x7e {
			return fmt.Sprintf("%q", v)
		}
	}
	return v
}
