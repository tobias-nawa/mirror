// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// HashParams are the values of Argon2id (RFC 9106, section 3.1).
type HashParams struct {
	// Memory is in KiB.
	Memory  uint32
	Time    uint32
	Threads uint8
	SaltLen int
	KeyLen  int
}

// defaultParams are the values of decision 0024: 19 MiB, 2 iterations, and 1 thread, the minimum of the OWASP
// password storage cheat sheet (https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
// The salt has 16 bytes (docs/concepts/05-roles-and-auth.md), and the hash 32 bytes, the tag length that RFC 9106,
// section 4 uses in its recommended options.
var defaultParams = HashParams{Memory: 19 * 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}

// Upper bounds of a stored hash. The values come from the database, so a damaged field must not make one check use
// unbounded memory or time: 256 MiB, 16 iterations, and 16 threads are far above any value mirror writes. The lower
// bounds of a stored hash are the values of decision 0024 (see verifyPassword).
const (
	maxMemory  = 256 * 1024 // KiB
	maxTime    = 16
	maxThreads = 16
	minSalt    = 16
	maxSalt    = 64
	minKey     = 16
	maxKey     = 64
)

// argonVersion is the version 0x13 that the hash function implements; the encoded form writes it as v=19.
const argonVersion = argon2.Version

var b64 = base64.RawStdEncoding

// hashPassword hashes pw with p and a random salt from r, and encodes the result with the algorithm, its values,
// and the salt, so that the values can change later: $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>.
func hashPassword(r io.Reader, pw string, p HashParams) (string, error) {
	if err := p.check(); err != nil {
		return "", err
	}
	salt := make([]byte, p.SaltLen)
	if _, err := io.ReadFull(r, salt); err != nil {
		return "", fmt.Errorf("hash a password: read the salt: %w", err)
	}
	if p.KeyLen > maxKey {
		return "", fmt.Errorf("hash a password: a key of %d bytes is too long", p.KeyLen)
	}
	key := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, uint32(p.KeyLen))
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argonVersion, p.Memory, p.Time, p.Threads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// check refuses values outside the bounds that decodeHash accepts, so every hash that is written can be read.
func (p HashParams) check() error {
	if p.Memory < 8*uint32(p.Threads) || p.Memory > maxMemory || p.Time < 1 || p.Time > maxTime || p.Threads < 1 ||
		p.Threads > maxThreads || p.SaltLen < minSalt || p.SaltLen > maxSalt || p.KeyLen < minKey || p.KeyLen > maxKey {
		return fmt.Errorf("hash a password: the Argon2id values m=%d, t=%d, p=%d, salt %d, key %d are out of bounds",
			p.Memory, p.Time, p.Threads, p.SaltLen, p.KeyLen)
	}
	return nil
}

// encodedHash is a decoded hash of hashPassword.
type encodedHash struct {
	p    HashParams
	salt []byte
	key  []byte
}

var errHashFormat = errors.New("the stored password hash has an unknown format")

// errHashWeak means a stored hash uses values below the lower bounds. mirror never writes one, so the record is
// damaged or was put there, and the login fails.
var errHashWeak = errors.New("the stored password hash is weaker than decision 0024 allows")

// decodeHash reads a hash of hashPassword. It accepts only argon2id of version 19 within the bounds above.
func decodeHash(s string) (encodedHash, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argonVersion) {
		return encodedHash{}, errHashFormat
	}
	var h encodedHash
	if err := decodeParams(parts[3], &h.p); err != nil {
		return encodedHash{}, err
	}
	var err error
	if h.salt, err = b64.Strict().DecodeString(parts[4]); err != nil || len(h.salt) < minSalt || len(h.salt) > maxSalt {
		return encodedHash{}, errHashFormat
	}
	if h.key, err = b64.Strict().DecodeString(parts[5]); err != nil || len(h.key) < minKey || len(h.key) > maxKey {
		return encodedHash{}, errHashFormat
	}
	h.p.SaltLen, h.p.KeyLen = len(h.salt), len(h.key)
	return h, nil
}

// decodeParams reads "m=<KiB>,t=<iterations>,p=<threads>" in this order.
func decodeParams(s string, p *HashParams) error {
	fields := strings.Split(s, ",")
	if len(fields) != 3 {
		return errHashFormat
	}
	// Each value is parsed with the bit size of its field, so the conversions below cannot overflow.
	m, errM := hashParam(fields[0], "m=", 32, maxMemory)
	t, errT := hashParam(fields[1], "t=", 32, maxTime)
	threads, errP := hashParam(fields[2], "p=", 8, maxThreads)
	if errM != nil || errT != nil || errP != nil {
		return errHashFormat
	}
	// RFC 9106, section 3.1: the memory is at least 8 KiB per thread.
	if m < 8*threads {
		return errHashFormat
	}
	p.Memory, p.Time, p.Threads = uint32(m), uint32(t), uint8(threads)
	return nil
}

// hashParam reads one value "<name><number>" of an encoded hash: a number from 1 to most, in bits bits, written
// without a sign or leading zeros.
func hashParam(field, name string, bits int, most uint64) (uint64, error) {
	num, ok := strings.CutPrefix(field, name)
	n, err := strconv.ParseUint(num, 10, bits)
	if !ok || err != nil || n == 0 || n > most || num != strconv.FormatUint(n, 10) {
		return 0, errHashFormat
	}
	return n, nil
}

// equal compares two byte strings in time that depends only on their lengths. It is a variable so that a test can
// count the comparisons: every check of a password or a token compares once, also when the user or token is
// unknown, so the answer time does not say which part failed.
var equal = func(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// verifyPassword reports whether pw matches the encoded hash, and whether the hash should be made again because its
// values differ from want. A hash it cannot read, or one with a value below floor, is an error and never a match.
func verifyPassword(encoded, pw string, want, floor HashParams) (ok, rehash bool, err error) {
	h, err := decodeHash(encoded)
	if err != nil {
		return false, false, err
	}
	if h.p.Memory < floor.Memory || h.p.Time < floor.Time || h.p.Threads < floor.Threads ||
		h.p.SaltLen < floor.SaltLen || h.p.KeyLen < floor.KeyLen {
		return false, false, errHashWeak
	}
	if len(h.key) > maxKey {
		return false, false, errHashFormat
	}
	key := argon2.IDKey([]byte(pw), h.salt, h.p.Time, h.p.Memory, h.p.Threads, uint32(len(h.key)))
	if !equal(key, h.key) {
		return false, false, nil
	}
	return true, h.p != want, nil
}
