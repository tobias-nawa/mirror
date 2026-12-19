// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Token is the credential a client sent, unchecked; it prints redacted.
type Token = ecosystem.Token

func newToken(s string) Token { return ecosystem.NewToken(s) }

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
