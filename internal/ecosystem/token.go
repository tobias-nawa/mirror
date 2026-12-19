// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package ecosystem

import (
	"fmt"
	"io"
)

// redacted is what a Token prints in place of its value.
const redacted = "[redacted]"

// Token is the credential a client sent, unchecked. It prints as "[redacted]" in every format and in JSON, so
// that a log line or an error that names it by mistake does not leak it. The value sits behind a pointer: fmt
// does not call the methods of a value in an unexported field, so a Token inside another struct would print its
// fields, and for a pointer that is only an address.
type Token struct {
	p *string
}

// NewToken returns a Token that holds s. Only the routes of the repository port call it.
func NewToken(s string) Token { return Token{p: &s} }

// Reveal returns the credential. Only the token check of the core calls it.
func (t Token) Reveal() string {
	if t.p == nil {
		return ""
	}
	return *t.p
}

// Empty reports whether the client sent no credential.
func (t Token) Empty() bool { return t.Reveal() == "" }

// String returns "[redacted]", or "" for an empty Token.
func (t Token) String() string {
	if t.Empty() {
		return ""
	}
	return redacted
}

// GoString returns the same as String, so that %#v hides the value too.
func (t Token) GoString() string { return t.String() }

// Format writes String for every verb, so that %x or %q of a Token print no byte of it.
func (t Token) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, t.String()) }

// MarshalJSON returns String as a JSON string.
func (t Token) MarshalJSON() ([]byte, error) { return []byte(`"` + t.String() + `"`), nil }

// MarshalText returns String, for encoders that take a text form.
func (t Token) MarshalText() ([]byte, error) { return []byte(t.String()), nil }
