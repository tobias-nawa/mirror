// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"math/big"
	"slices"
)

// keyKind is the one kind of key an algorithm works with. RFC 8725 section 3.1: each key is used with exactly one
// algorithm, and this is checked, so an RSA public key can never be read as an HMAC secret or an EC key.
type keyKind int

const (
	kindRSA keyKind = iota + 1
	kindP256
	kindP384
	kindEd25519
)

// algorithm is one JWS algorithm this package can verify (RFC 7518 section 3, RFC 8037 section 3.1, RFC 9864
// section 4.1). hash is the hash of at_hash (Core 3.1.3.6); zero means at_hash is not defined for the algorithm.
type algorithm struct {
	kind keyKind
	hash crypto.Hash
}

// algorithms lists every algorithm with verification code. No MAC algorithm is here: HS256 with a public key as the
// secret is the substitution attack of RFC 8725 section 2.1. EdDSA and Ed25519 are the deprecated and the fully
// specified name of the same algorithm (RFC 9864 section 4.1.2). Core 3.1.3.6 defines at_hash through the hash of
// alg, which EdDSA does not name, so a token with at_hash and either name is refused.
var algorithms = map[string]algorithm{
	"RS256":   {kind: kindRSA, hash: crypto.SHA256},
	"ES256":   {kind: kindP256, hash: crypto.SHA256},
	"ES384":   {kind: kindP384, hash: crypto.SHA384},
	"EdDSA":   {kind: kindEd25519},
	"Ed25519": {kind: kindEd25519},
}

func supportedAlgorithms() []string {
	names := make([]string, 0, len(algorithms))
	for name := range algorithms {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ecSize is the length of one coordinate and of R and of S for the curve (RFC 7518 sections 3.4 and 6.2.1.2).
func ecSize(k keyKind) int {
	if k == kindP384 {
		return 48
	}
	return 32
}

// verifySignature checks sig over input with pub. The kind of pub was fixed when the key was parsed, and the caller
// checked that it matches alg; the type switch checks it again.
func verifySignature(alg algorithm, pub crypto.PublicKey, input, sig []byte) error {
	ok := false
	switch alg.kind {
	case kindRSA:
		k, isRSA := pub.(*rsa.PublicKey)
		if isRSA {
			sum := sha256.Sum256(input)
			ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) == nil
		}
	case kindP256, kindP384:
		k, isEC := pub.(*ecdsa.PublicKey)
		if isEC {
			ok = verifyECDSA(k, alg.kind, input, sig)
		}
	case kindEd25519:
		k, isEd := pub.(ed25519.PublicKey)
		if isEd && len(sig) == ed25519.SignatureSize {
			ok = ed25519.Verify(k, input, sig)
		}
	}
	if !ok {
		return errors.New("the signature does not match")
	}
	return nil
}

// verifyECDSA checks a JWS ECDSA signature, which is R and S of fixed length one after the other, not ASN.1
// (RFC 7518 section 3.4).
func verifyECDSA(k *ecdsa.PublicKey, kind keyKind, input, sig []byte) bool {
	size := ecSize(kind)
	if len(sig) != 2*size || k.Params().BitSize != 8*size {
		return false
	}
	r := new(big.Int).SetBytes(sig[:size])
	s := new(big.Int).SetBytes(sig[size:])
	if kind == kindP384 {
		sum := sha512.Sum384(input)
		return ecdsa.Verify(k, sum[:], r, s)
	}
	sum := sha256.Sum256(input)
	return ecdsa.Verify(k, sum[:], r, s)
}
