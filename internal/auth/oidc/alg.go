// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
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
)

// p256Size is the length of one P-256 coordinate and of R and of S (RFC 7518 sections 3.4 and 6.2.1.2).
const p256Size = 32

// algorithm is one JWS algorithm this package can verify (RFC 7518 section 3). hash is the hash of at_hash
// (Core 3.1.3.6).
type algorithm struct {
	kind keyKind
	hash crypto.Hash
}

// algorithms is the fixed list of decision 0023: RS256 and ES256. Another algorithm needs a decision first. No MAC
// algorithm is here: HS256 with a public key as the secret is the substitution attack of RFC 8725 section 2.1.
var algorithms = map[string]algorithm{
	"RS256": {kind: kindRSA, hash: crypto.SHA256},
	"ES256": {kind: kindP256, hash: crypto.SHA256},
}

func supportedAlgorithms() []string {
	names := make([]string, 0, len(algorithms))
	for name := range algorithms {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// verifySignature checks sig over input with pub. The kind of pub was fixed when the key was parsed, and the caller
// checked that it matches alg; the type switch checks it again.
func verifySignature(alg algorithm, pub crypto.PublicKey, input, sig []byte) error {
	ok := false
	sum := sha256.Sum256(input)
	switch alg.kind {
	case kindRSA:
		if k, isRSA := pub.(*rsa.PublicKey); isRSA {
			ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) == nil
		}
	case kindP256:
		if k, isEC := pub.(*ecdsa.PublicKey); isEC {
			ok = verifyES256(k, sum[:], sig)
		}
	}
	if !ok {
		return errors.New("the signature does not match")
	}
	return nil
}

// verifyES256 checks a JWS ECDSA signature, which is R and S of fixed length one after the other, not ASN.1
// (RFC 7518 section 3.4).
func verifyES256(k *ecdsa.PublicKey, digest, sig []byte) bool {
	if len(sig) != 2*p256Size || k.Params().BitSize != 8*p256Size {
		return false
	}
	r := new(big.Int).SetBytes(sig[:p256Size])
	s := new(big.Int).SetBytes(sig[p256Size:])
	return ecdsa.Verify(k, digest, r, s)
}
