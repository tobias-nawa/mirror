// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
)

const (
	// maxKeySetBytes bounds a key set. No specification limits it; 256 KiB holds 100 RSA keys of 8192 bits with a
	// certificate chain each.
	maxKeySetBytes = 256 << 10
	// maxKeys bounds the keys of one set, and with it the parsing work for one fetch.
	maxKeys = 100
	// minRSABits is the smallest RSA key: "A key of size 2048 bits or larger MUST be used" (RFC 7518 section 3.3).
	minRSABits = 2048
	// maxRSABits bounds the CPU time of one RSA check, which grows with the key size. It is the limit Go's
	// crypto/tls applies to RSA keys in certificates since the fix for CVE-2023-29409.
	maxRSABits = 8192
	// maxRSAExponent keeps e in an int on every platform, the bound of Go's crypto/rsa.
	maxRSAExponent = 1<<31 - 1
)

// ErrUnknownKey is returned when the ID token names a key that the key set does not hold. Core 10.1.1: the caller
// may fetch the key set again, at a rate it limits, and check the token once more.
var ErrUnknownKey = errors.New("oidc: the key set holds no key with the kid of the ID token")

// privateMembers are the JWK members of private and symmetric keys (RFC 7518 sections 6.3.2, 6.2.2, 6.4, and
// RFC 8037 section 2). Discovery 1.0 section 3: the key set "MUST NOT contain private or symmetric key values".
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// KeySet is the parsed key set of a provider: the keys that can check a signature, by kid.
type KeySet struct {
	byKID   map[string]*publicKey
	noKID   []*publicKey
	ignored map[string]string
}

// publicKey is one usable key, bound to exactly one algorithm (RFC 8725 section 3.1).
type publicKey struct {
	kid  string
	kind keyKind
	pub  crypto.PublicKey
}

// ParseKeySet parses a JWK set (RFC 7517 section 5). Keys whose type, curve, size, or use this package does not
// support are ignored, as RFC 7517 section 5 says. The whole set is refused when it holds a private or symmetric
// key, two usable keys with one kid, or no usable key.
func ParseKeySet(data []byte) (*KeySet, error) {
	if len(data) > maxKeySetBytes {
		return nil, fmt.Errorf("oidc: key set is larger than %d bytes", maxKeySetBytes)
	}
	obj, err := parseObject(data)
	if err != nil {
		return nil, fmt.Errorf("oidc: key set: %w", err)
	}
	raw, ok := obj["keys"]
	if !ok || first(raw) != '[' {
		return nil, errors.New("oidc: key set: keys is missing or not a list")
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, errors.New("oidc: key set: keys is not a list")
	}
	if len(entries) > maxKeys {
		return nil, fmt.Errorf("oidc: key set holds more than %d keys", maxKeys)
	}
	set := &KeySet{byKID: map[string]*publicKey{}, ignored: map[string]string{}}
	for _, entry := range entries {
		if err := set.add(entry); err != nil {
			return nil, fmt.Errorf("oidc: key set: %w", err)
		}
	}
	if len(set.byKID)+len(set.noKID) == 0 {
		return nil, errors.New("oidc: key set holds no key that can check an ID token")
	}
	return set, nil
}

// add parses one key and adds it when it is usable.
func (s *KeySet) add(entry json.RawMessage) error {
	obj, err := parseObject(entry)
	if err != nil {
		return fmt.Errorf("a key: %w", err)
	}
	for _, m := range privateMembers {
		if _, ok := obj[m]; ok {
			return errors.New("it holds a private or symmetric key")
		}
	}
	kid, hasKID, err := obj.str("kid")
	if err != nil {
		return err
	}
	if hasKID && (kid == "" || hasControl(kid)) {
		return errors.New("a kid is empty or holds a control character")
	}
	key, reason := parseKey(obj)
	if key == nil {
		if hasKID {
			s.ignored[kid] = reason
		}
		return nil
	}
	if !hasKID {
		s.noKID = append(s.noKID, key)
		return nil
	}
	if _, dup := s.byKID[kid]; dup {
		return errors.New("two keys have the same kid")
	}
	key.kid = kid
	s.byKID[kid] = key
	delete(s.ignored, kid)
	return nil
}

// parseKey returns the key, or nil and the reason it is ignored.
func parseKey(obj object) (*publicKey, string) {
	if reason := checkUse(obj); reason != "" {
		return nil, reason
	}
	kty, _, err := obj.str("kty")
	if err != nil {
		return nil, err.Error()
	}
	var key *publicKey
	var reason string
	switch kty {
	case "RSA":
		key, reason = parseRSA(obj)
	case "EC":
		key, reason = parseEC(obj)
	case "OKP":
		key, reason = parseOKP(obj)
	default:
		return nil, "its key type is not RSA, EC, or OKP"
	}
	if key == nil {
		return nil, reason
	}
	// A key that names its algorithm is used with that one only (RFC 7517 section 4.4, RFC 8725 section 3.1).
	alg, hasAlg, err := obj.str("alg")
	if err != nil {
		return nil, err.Error()
	}
	if hasAlg && (algorithms[alg].kind != key.kind || algorithms[alg].kind == 0) {
		return nil, "its alg does not match its key type"
	}
	return key, ""
}

// checkUse ignores keys meant for encryption: use other than "sig" (RFC 7517 section 4.2) or key_ops without
// "verify" (section 4.3).
func checkUse(obj object) string {
	use, hasUse, err := obj.str("use")
	if err != nil {
		return err.Error()
	}
	if hasUse && use != "sig" {
		return "its use is not sig"
	}
	ops, hasOps, err := obj.strList("key_ops")
	if err != nil {
		return err.Error()
	}
	if hasOps && !slices.Contains(ops, "verify") {
		return "its key_ops do not contain verify"
	}
	return ""
}

// b64Member decodes a base64url member of a key.
func b64Member(obj object, name string) ([]byte, string) {
	s, ok, err := obj.str(name)
	if err != nil || !ok {
		return nil, name + " is missing"
	}
	b, err := decodeB64(s)
	if err != nil {
		return nil, name + " is not base64url"
	}
	return b, ""
}

// parseRSA reads n and e (RFC 7518 section 6.3.1). Both must use the fewest octets, as section 6.3.1 says.
func parseRSA(obj object) (*publicKey, string) {
	n, reason := b64Member(obj, "n")
	if n == nil {
		return nil, reason
	}
	e, reason := b64Member(obj, "e")
	if e == nil {
		return nil, reason
	}
	if len(n) == 0 || n[0] == 0 || len(e) == 0 || e[0] == 0 || len(e) > 4 {
		return nil, "n or e is not in its shortest form"
	}
	modulus := new(big.Int).SetBytes(n)
	bits := modulus.BitLen()
	if bits < minRSABits || bits > maxRSABits {
		return nil, fmt.Sprintf("the RSA key has %d bits; allowed are %d to %d", bits, minRSABits, maxRSABits)
	}
	if modulus.Bit(0) == 0 {
		return nil, "the RSA modulus is even"
	}
	var exp uint64
	for _, b := range e {
		exp = exp<<8 | uint64(b)
	}
	if exp < 3 || exp%2 == 0 || exp > maxRSAExponent {
		return nil, "the RSA exponent is not an odd number from 3 to 2^31-1"
	}
	return &publicKey{kind: kindRSA, pub: &rsa.PublicKey{N: modulus, E: int(exp)}}, ""
}

// parseEC reads a P-256 or P-384 point. x and y have the full length of a coordinate (RFC 7518 section 6.2.1.2),
// and the point must lie on the curve.
func parseEC(obj object) (*publicKey, string) {
	crv, _, err := obj.str("crv")
	if err != nil {
		return nil, err.Error()
	}
	var kind keyKind
	var curve elliptic.Curve
	switch crv {
	case "P-256":
		kind, curve = kindP256, elliptic.P256()
	case "P-384":
		kind, curve = kindP384, elliptic.P384()
	default:
		return nil, "its curve is not P-256 or P-384"
	}
	x, reason := b64Member(obj, "x")
	if x == nil {
		return nil, reason
	}
	y, reason := b64Member(obj, "y")
	if y == nil {
		return nil, reason
	}
	size := ecSize(kind)
	if len(x) != size || len(y) != size {
		return nil, "x or y does not have the length of the curve"
	}
	point := append(append([]byte{4}, x...), y...)
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, "the point is not on the curve"
	}
	return &publicKey{kind: kind, pub: pub}, ""
}

// parseOKP reads an Ed25519 key (RFC 8037 section 2).
func parseOKP(obj object) (*publicKey, string) {
	crv, _, err := obj.str("crv")
	if err != nil {
		return nil, err.Error()
	}
	if crv != "Ed25519" {
		return nil, "its curve is not Ed25519"
	}
	x, reason := b64Member(obj, "x")
	if x == nil {
		return nil, reason
	}
	if len(x) != ed25519.PublicKeySize {
		return nil, "x does not have the length of an Ed25519 key"
	}
	return &publicKey{kind: kindEd25519, pub: ed25519.PublicKey(x)}, ""
}

// lookup returns the key for a token header. Without a kid, Core 10.1 allows only a key set with one key.
func (s *KeySet) lookup(kid string, hasKID bool, algName string) (*publicKey, error) {
	var key *publicKey
	switch {
	case hasKID:
		key = s.byKID[kid]
		if key == nil {
			if reason, ok := s.ignored[kid]; ok {
				return nil, fmt.Errorf("oidc: the key of the ID token was ignored: %s", reason)
			}
			return nil, ErrUnknownKey
		}
	case len(s.byKID)+len(s.noKID) == 1:
		key = s.only()
	default:
		return nil, errors.New("oidc: the ID token names no kid and the key set holds more than one key")
	}
	if algorithms[algName].kind != key.kind {
		return nil, fmt.Errorf("oidc: the key of the ID token is not a key for %s", algName)
	}
	return key, nil
}

func (s *KeySet) only() *publicKey {
	for _, k := range s.byKID {
		return k
	}
	return s.noKID[0]
}
