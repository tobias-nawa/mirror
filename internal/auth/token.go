// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// TokenKind is pull, for the repository port, or api, for the user API, the admin API, and the metrics port.
type TokenKind string

// The kinds of token.
const (
	PullToken TokenKind = "pull"
	APIToken  TokenKind = "api"
)

// The parts of a token: mirror_<kind>_<id>_<secret>. A secret scanner finds a leaked token by the prefix, and the id
// names it in logs without revealing it (docs/concepts/05-roles-and-auth.md).
const (
	tokenPrefix = "mirror_"
	// idBytes is the size of the random id: 64 bits make a collision between two tokens of one installation
	// unlikely, and the database refuses one that happens.
	idBytes = 8
	// secretBytes is the size of the secret: 256 bits, as the concept sets.
	secretBytes = 32
	// maxTokenLen bounds the input that ParseToken reads: the longest kind, the id, the secret, and three
	// separators.
	maxTokenLen = len(tokenPrefix) + len("pull") + 1 + 2*idBytes + 1 + 2*secretBytes
)

const redacted = "[redacted]"

// Secret holds a token or the break-glass secret as it is shown once. Every way of printing or encoding it writes
// "[redacted]"; Reveal returns the value.
type Secret struct {
	v string
}

// Reveal returns the value, for the one time it is shown.
func (s Secret) Reveal() string { return s.v }

// String returns "[redacted]".
func (Secret) String() string { return redacted }

// GoString returns "[redacted]".
func (Secret) GoString() string { return redacted }

// Format writes "[redacted]" for every verb.
func (Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// MarshalJSON writes "[redacted]" as a JSON string.
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText writes "[redacted]".
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// LogValue writes "[redacted]" to a log/slog record.
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// newToken makes a token of kind from r, which is crypto/rand outside tests. It returns the id, the token as shown
// once, and the SHA-256 of the secret part, the only part the database keeps.
func newToken(r io.Reader, kind TokenKind) (string, Secret, [32]byte, error) {
	buf := make([]byte, idBytes+secretBytes)
	defer clear(buf)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", Secret{}, [32]byte{}, fmt.Errorf("make a token: read random bytes: %w", err)
	}
	id := hex.EncodeToString(buf[:idBytes])
	secret := hex.EncodeToString(buf[idBytes:])
	return id, Secret{v: tokenPrefix + string(kind) + "_" + id + "_" + secret}, sha256.Sum256([]byte(secret)), nil
}

// parsedToken is a token split into its parts.
type parsedToken struct {
	kind   TokenKind
	id     string
	secret string
}

// parseToken splits s into kind, id, and secret. It accepts only the exact format, lower-case hex included, so one
// token has one spelling.
func parseToken(s string) (parsedToken, bool) {
	if len(s) > maxTokenLen {
		return parsedToken{}, false
	}
	rest, ok := strings.CutPrefix(s, tokenPrefix)
	if !ok {
		return parsedToken{}, false
	}
	kind, rest, ok := strings.Cut(rest, "_")
	if !ok || (kind != string(PullToken) && kind != string(APIToken)) {
		return parsedToken{}, false
	}
	id, secret, ok := strings.Cut(rest, "_")
	if !ok || !isLowerHex(id, idBytes) || !isLowerHex(secret, secretBytes) {
		return parsedToken{}, false
	}
	return parsedToken{kind: TokenKind(kind), id: id, secret: secret}, true
}

// LooksLikeToken reports whether s has the format of a mirror token. The repository port accepts a header that holds
// the token alone only when this is true, because some package clients send the token as the whole header value.
func LooksLikeToken(s string) bool {
	_, ok := parseToken(s)
	return ok
}

func isLowerHex(s string, n int) bool {
	if len(s) != 2*n {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
