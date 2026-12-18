// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"fmt"
	"log/slog"
)

const redacted = "[redacted]"

// Secret holds a value that must not reach a log, an error, or an API response: a token, the PKCE verifier,
// state, nonce, or the client secret. Every way of printing or encoding it writes "[redacted]"; Reveal returns
// the value.
type Secret struct {
	v string
}

// NewSecret wraps s.
func NewSecret(s string) Secret { return Secret{v: s} }

// Reveal returns the value.
func (s Secret) Reveal() string { return s.v }

// IsZero reports whether s is empty.
func (s Secret) IsZero() bool { return s.v == "" }

// String returns "[redacted]".
func (s Secret) String() string { return redacted }

// GoString returns "[redacted]".
func (s Secret) GoString() string { return redacted }

// Format writes "[redacted]" for every verb, so %x or %q cannot print the value.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// MarshalJSON writes "[redacted]" as a JSON string.
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText writes "[redacted]".
func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// LogValue writes "[redacted]" to a log/slog record.
func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }
