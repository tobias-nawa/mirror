// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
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

// newToken returns a Token that holds s.
func newToken(s string) Token { return Token{p: &s} }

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

// tokenFrom reads the credential from the Authorization header: a bearer token (RFC 6750, section 2.1) or the
// password of HTTP Basic authentication (RFC 7617), whose user name is not checked
// (docs/concepts/05-roles-and-auth.md, "Tokens"). No header gives an empty Token. A header that is there but
// cannot be read is false: the client meant to authenticate, so the request must not go on without a token.
func tokenFrom(h http.Header) (Token, bool) {
	values := h.Values("Authorization")
	switch len(values) {
	case 0:
		return Token{}, true
	case 1:
	default:
		return Token{}, false
	}
	scheme, cred, ok := strings.Cut(values[0], " ")
	if !ok {
		return Token{}, false
	}
	cred = strings.Trim(cred, " ")
	// The scheme is case-insensitive (RFC 9110, section 11.1).
	switch {
	case strings.EqualFold(scheme, "Bearer"):
		return bearer(cred)
	case strings.EqualFold(scheme, "Basic"):
		return basic(cred)
	}
	return Token{}, false
}

// bearer checks the token68 syntax of RFC 9110, section 11.2: letters, digits, "-._~+/", then "=" for padding.
func bearer(cred string) (Token, bool) {
	body := strings.TrimRight(cred, "=")
	if body == "" {
		return Token{}, false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !lowerOrDigit(c) && !('A' <= c && c <= 'Z') && strings.IndexByte("-._~+/", c) < 0 {
			return Token{}, false
		}
	}
	return newToken(cred), true
}

// basic decodes "user:password" and returns the password. RFC 7617, section 2: the user name has no colon, so the
// first colon ends it, and neither part has a control character.
func basic(cred string) (Token, bool) {
	raw, err := base64.StdEncoding.DecodeString(cred)
	if err != nil {
		return Token{}, false
	}
	_, pass, ok := strings.Cut(string(raw), ":")
	if !ok || pass == "" || hasControl(string(raw)) {
		return Token{}, false
	}
	return newToken(pass), true
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
