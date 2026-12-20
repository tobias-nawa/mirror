// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// maxTokenBytes bounds an ID token. No specification limits it; 64 KiB holds more than 1000 group names of 40
// bytes each, and it bounds the memory one login costs.
const maxTokenBytes = 64 << 10

// jws is a parsed JWS in compact serialization (RFC 7515 section 7.1) whose signature is not yet checked.
type jws struct {
	alg       string
	kid       string
	hasKID    bool
	input     []byte
	payload   []byte
	signature []byte
}

// b64URL decodes base64url without padding (RFC 7515 section 2). Strict refuses bits after the last full octet, so
// one value has one encoding.
var b64URL = base64.RawURLEncoding.Strict()

// decodeB64 decodes base64url. It refuses every character outside the alphabet first: the decoder of encoding/base64
// skips CR and LF, so a value with line breaks would decode to the same bytes as one without.
func decodeB64(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, errors.New("not base64url without padding")
		}
	}
	return b64URL.DecodeString(s)
}

// parseJWS splits and decodes a compact JWS and checks its header. It does not check the signature.
func parseJWS(raw string) (*jws, error) {
	if len(raw) > maxTokenBytes {
		return nil, fmt.Errorf("oidc: the ID token is larger than %d bytes", maxTokenBytes)
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("oidc: the ID token is not a JWS of three parts; encrypted ID tokens are not supported")
	}
	var dec [3][]byte
	for i, p := range parts {
		b, err := decodeB64(p)
		if err != nil || len(b) == 0 {
			return nil, fmt.Errorf("oidc: part %d of the ID token is empty or not base64url", i+1)
		}
		dec[i] = b
	}
	t := &jws{input: []byte(parts[0] + "." + parts[1]), payload: dec[1], signature: dec[2]}
	if err := t.readHeader(dec[0]); err != nil {
		return nil, err
	}
	return t, nil
}

// readHeader reads alg and kid and refuses what this package does not handle. RFC 7515 section 4.1.11: a header
// with crit must be refused when its extensions are not understood, and this package understands none. A cty marks
// a nested token, and a typ other than JWT marks a token of another kind (RFC 8725 section 3.11).
func (t *jws) readHeader(data []byte) error {
	h, err := parseObject(data)
	if err != nil {
		return fmt.Errorf("oidc: ID token header: %w", err)
	}
	alg, err := h.reqStr("alg")
	if err != nil {
		return fmt.Errorf("oidc: ID token header: %w", err)
	}
	if strings.EqualFold(alg, "none") {
		return errors.New("oidc: the ID token is not signed (alg none)")
	}
	t.alg = alg
	for _, name := range []string{"crit", "cty", "enc", "zip", "b64"} {
		if _, ok := h[name]; ok {
			return fmt.Errorf("oidc: the ID token header has %s, which is not supported", name)
		}
	}
	typ, hasTyp, err := h.str("typ")
	if err != nil {
		return fmt.Errorf("oidc: ID token header: %w", err)
	}
	if hasTyp && !strings.EqualFold(typ, "JWT") {
		return errors.New("oidc: the ID token header has a typ other than JWT")
	}
	t.kid, t.hasKID, err = h.str("kid")
	if err != nil {
		return fmt.Errorf("oidc: ID token header: %w", err)
	}
	if t.hasKID && t.kid == "" {
		return errors.New("oidc: the ID token header has an empty kid")
	}
	return nil
}
