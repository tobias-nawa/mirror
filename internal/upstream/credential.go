// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

const redacted = "[redacted]"

// Credential is the Authorization header for one target. The zero value is no credential. Every way of printing
// or encoding it writes "[redacted]".
type Credential struct {
	header string
}

// BasicCredential returns a credential for HTTP basic authentication (RFC 7617). The user must not contain a
// colon, and neither value may contain a control character (RFC 7617, section 2).
func BasicCredential(user, password string) (Credential, error) {
	if user == "" || strings.Contains(user, ":") || hasControl(user) {
		return Credential{}, errors.New("basic credential: the user must be set and contain no colon or control character")
	}
	if password == "" || hasControl(password) {
		return Credential{}, errors.New("basic credential: the password must be set and contain no control character")
	}
	return Credential{header: "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))}, nil
}

// BearerCredential returns a bearer token credential. The token must have the b64token form of RFC 6750,
// section 2.1, so it cannot break out of the header.
func BearerCredential(token string) (Credential, error) {
	if !isB64Token(token) {
		return Credential{}, errors.New("bearer credential: the token must be letters, digits, and -._~+/ with trailing =")
	}
	return Credential{header: "Bearer " + token}, nil
}

// IsZero reports whether c holds no credential.
func (c Credential) IsZero() bool { return c.header == "" }

// String returns "[redacted]".
func (c Credential) String() string { return redacted }

// GoString returns "[redacted]".
func (c Credential) GoString() string { return redacted }

// Format writes "[redacted]" for every verb, so %x or %q cannot print the secret.
func (c Credential) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// MarshalJSON writes "[redacted]" as a JSON string.
func (c Credential) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText writes "[redacted]".
func (c Credential) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// LogValue writes "[redacted]" to a log/slog record.
func (c Credential) LogValue() slog.Value { return slog.StringValue(redacted) }

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// isB64Token checks b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"=" (RFC 6750, 2.1).
func isB64Token(s string) bool {
	body := strings.TrimRight(s, "=")
	if body == "" {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~+/", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}
