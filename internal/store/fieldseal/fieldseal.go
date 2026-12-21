// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package fieldseal seals the secret fields of the database, such as a password hash, with a key derived from the
// key of the database (decision 0032).
package fieldseal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
)

// ErrOpen means a sealed secret field does not open: it was changed, or it was copied from another row or
// another database.
var ErrOpen = errors.New("the sealed field does not open")

// fieldKeyInfo is the HKDF info label of the key for secret fields, "mirror store field seal v1". Each purpose of a
// key derived from the database key has a label of its own, so two purposes never share a key (RFC 5869, section
// 3.2).
const fieldKeyInfo = "mirror store field seal v1"

// sealVersion is the first byte of a sealed field. A later change of the key or the cipher gets a new byte, so an
// old field can still be read.
const sealVersion = 1

// New returns AES-256-GCM with a key derived from the database key. A secret field is sealed with it on
// top of the encrypted file (decision 0032), so a reader of the open database, such as a query that returns more
// than it should, gets no usable secret. Each node has its own database key, so the sealed bytes are node state; the
// agreed value is the plain one.
func New(dbKey []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, dbKey, nil, fieldKeyInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("derive the key of secret fields: %w", err)
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("derive the key of secret fields: %w", err)
	}
	// A random nonce of 96 bits per seal; the limit of 2^32 seals per key is far above the number of secret fields
	// that one database writes (https://pkg.go.dev/crypto/cipher#NewGCMWithRandomNonce).
	return cipher.NewGCMWithRandomNonce(block)
}

// Seal encrypts plain and binds it to field, the table, column, and row it is stored in, so a sealed value
// copied into another row does not open there.
func Seal(aead cipher.AEAD, plain []byte, field string) []byte {
	return aead.Seal([]byte{sealVersion}, nil, plain, []byte(field))
}

// Open decrypts a value of Seal. The error names the field, never the value.
func Open(aead cipher.AEAD, sealed []byte, field string) ([]byte, error) {
	if len(sealed) < 1 || sealed[0] != sealVersion {
		return nil, fmt.Errorf("%s: %w: unknown format; restore a backup", field, ErrOpen)
	}
	plain, err := aead.Open(nil, nil, sealed[1:], []byte(field))
	if err != nil {
		return nil, fmt.Errorf("%s: %w with this database key; restore a backup", field, ErrOpen)
	}
	return plain, nil
}
