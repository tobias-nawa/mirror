// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package ecosystem

import (
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

func TestError(t *testing.T) {
	cause := errors.New("connection reset")
	tests := []struct {
		name string
		err  *Error
		want string
	}{
		{"without cause", Errorf(CodeNotFound, "no module %s", "example.com/m"), "not-found: no module example.com/m"},
		{"with cause", &Error{Code: CodeUpstreamUnavailable, Msg: "no answer", Err: cause},
			"upstream-unavailable: no answer: connection reset"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Fatalf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
	wrapped := &Error{Code: CodeNotFound, Msg: "x", Err: ErrNotFound}
	if !errors.Is(wrapped, ErrNotFound) {
		t.Fatal("Error does not unwrap to its cause")
	}
}

func TestReadAll(t *testing.T) {
	tests := []struct {
		name  string
		data  string
		limit int64
		code  string
	}{
		{"under", "abc", 4, ""},
		{"at limit", "abcd", 4, ""},
		{"over", "abcde", 4, CodeSizeLimit},
		{"empty", "", 0, ""},
		{"over zero", "a", 0, CodeSizeLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadAll(strings.NewReader(tt.data), tt.limit, "the list")
			if tt.code == "" {
				if err != nil || string(got) != tt.data {
					t.Fatalf("ReadAll = %q, %v", got, err)
				}
				return
			}
			var ee *Error
			if !errors.As(err, &ee) || ee.Code != tt.code || got != nil {
				t.Fatalf("ReadAll = %q, %v, want code %s", got, err, tt.code)
			}
		})
	}
	readErr := errors.New("read failed")
	if _, err := ReadAll(iotest.ErrReader(readErr), 10, "the list"); !errors.Is(err, readErr) {
		t.Fatalf("ReadAll error = %v, want the read error", err)
	}
}
