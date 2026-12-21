// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package ecosystem

import (
	"errors"
	"fmt"
	"io"
)

// Codes of the errors that are not decisions and that an adapter can find itself
// (docs/concepts/04-policy-model.md, "Errors that are not decisions").
const (
	CodeNotFound            = "not-found"
	CodeSizeLimit           = "size-limit"
	CodeUpstreamUnavailable = "upstream-unavailable"
	CodeFormatUnsupported   = "format-unsupported"
)

// ErrNotFound is the error a Fetcher wraps when the upstream does not have the document.
var ErrNotFound = errors.New("the upstream does not have this document")

// ErrIndexFull is the error an adapter wraps when the indexes it keeps in memory reach the limit of the package type
// (types.<type>.max_listed_packages) and a new one does not fit. The core raises an alert for it.
var ErrIndexFull = errors.New("the package lists in memory reach their limit")

// ErrHidden is the error Render returns when every version that the answer could name is hidden.
var ErrHidden = errors.New("every version this answer could name is hidden")

// Error is an error with a code of docs/concepts/04-policy-model.md. Msg is safe to show to the client: it holds
// no text of an upstream response.
type Error struct {
	Code string
	Msg  string
	Err  error // the cause, for the log; never shown to the client
}

func (e *Error) Error() string {
	if e.Err != nil {
		return e.Code + ": " + e.Msg + ": " + e.Err.Error()
	}
	return e.Code + ": " + e.Msg
}

func (e *Error) Unwrap() error { return e.Err }

// Errorf returns an *Error with the code and a message built from format and args.
func Errorf(code, format string, args ...any) *Error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// ReadAll reads r up to limit bytes. A longer document is an error with the code CodeSizeLimit, so an upstream
// cannot fill the memory of mirror with one answer. what names the document in the message.
func ReadAll(r io.Reader, limit int64, what string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, Errorf(CodeSizeLimit, "%s is larger than %d bytes", what, limit)
	}
	return data, nil
}
