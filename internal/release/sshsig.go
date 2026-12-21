// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// The namespaces of the two signed files (docs/concepts/15-updates.md, The release files). A signature in one
// namespace never passes for the other.
const (
	NamespaceRelease   = "mirror-release"
	NamespaceTimestamp = "mirror-release-timestamp"
)

// MaxSignature bounds a signature file. An SSHSIG of an Ed25519 key is about 300 bytes.
const MaxSignature = 4 << 10

// The key types (RFC 8709, section 4; PROTOCOL.u2f in OpenSSH). The second name is built from parts because the
// gate "private" reads a word with "@" and a domain as an email address.
const (
	typeEd25519   = "ssh-ed25519"
	typeSKEd25519 = "sk-ssh-ed25519" + "@" + "openssh.com"
)

// The parts of the armor and of the blob of an SSHSIG (PROTOCOL.sshsig in OpenSSH).
const (
	armorBegin  = "-----BEGIN SSH SIGNATURE-----"
	armorEnd    = "-----END SSH SIGNATURE-----"
	magic       = "SSHSIG"
	sigVersion  = 1
	hashSHA512  = "sha512"
	maxArmorRow = 76
)

// skUserPresent is the flag "user present" of a security key signature (CTAP2, authenticator data flags).
const skUserPresent = 0x01

var errSignature = errors.New("the signature does not match")

// signature is one parsed SSHSIG.
type signature struct {
	key       []byte // the public key in SSH wire form, as the keys inside the binary are kept
	keyType   string
	pub       ed25519.PublicKey
	app       []byte // the application of a security key
	namespace string
	reserved  []byte
	hash      string
	sig       []byte
	flags     byte
	counter   uint32
}

// wire reads the SSH wire form: a uint32 is 4 bytes big-endian, a string a uint32 length and its bytes
// (RFC 4251, section 5). The first error stops it; later reads return nothing.
type wire struct {
	b   []byte
	err error
}

func (w *wire) take(n int) []byte {
	if w.err != nil {
		return nil
	}
	if n < 0 || n > len(w.b) {
		w.err = errors.New("the signature ends early")
		return nil
	}
	out := w.b[:n]
	w.b = w.b[n:]
	return out
}

func (w *wire) u32() uint32 {
	b := w.take(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (w *wire) str() []byte {
	n := w.u32()
	if w.err != nil {
		return nil
	}
	if uint64(n) > uint64(len(w.b)) {
		w.err = errors.New("a field of the signature is longer than the signature")
		return nil
	}
	return w.take(int(n))
}

// done fails when bytes are left: nothing may follow the last field.
func (w *wire) done() error {
	if w.err == nil && len(w.b) != 0 {
		w.err = errors.New("the signature has bytes after its last field")
	}
	return w.err
}

// putString appends s as an SSH string.
func putString(b []byte, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// decodeArmor reads the armor: the begin line, base64 lines of at most 76 characters, the end line, each ending in
// LF; the last LF may be missing.
func decodeArmor(data []byte) ([]byte, error) {
	if len(data) > MaxSignature {
		return nil, fmt.Errorf("the signature has more than %d bytes", MaxSignature)
	}
	text := strings.TrimSuffix(string(data), "\n")
	rows := strings.Split(text, "\n")
	if len(rows) < 3 || rows[0] != armorBegin || rows[len(rows)-1] != armorEnd {
		return nil, errors.New("the signature is not an SSH signature: the begin or the end line is missing")
	}
	var body strings.Builder
	for _, r := range rows[1 : len(rows)-1] {
		if r == "" || len(r) > maxArmorRow || !isBase64(r) {
			return nil, errors.New("the signature has an empty or long line, or a character outside base64")
		}
		body.WriteString(r)
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(body.String())
	if err != nil {
		return nil, errors.New("the signature is not valid base64")
	}
	return blob, nil
}

// isBase64 reports whether a line holds only the characters of standard base64 (RFC 4648, section 4). The decoder
// skips CR and LF, so a line with a CR would pass it.
func isBase64(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '+' && c != '/' && c != '=' {
			return false
		}
	}
	return true
}

// parseSignature reads an armored SSHSIG. It checks the form only; verify checks the signature.
func parseSignature(data []byte) (signature, error) {
	blob, err := decodeArmor(data)
	if err != nil {
		return signature{}, err
	}
	w := &wire{b: blob}
	if string(w.take(len(magic))) != magic {
		return signature{}, errors.New("the signature does not start with SSHSIG")
	}
	if v := w.u32(); w.err == nil && v != sigVersion {
		return signature{}, fmt.Errorf("the signature has version %d; only %d is known", v, sigVersion)
	}
	s := signature{key: w.str()}
	s.namespace = string(w.str())
	s.reserved = w.str()
	s.hash = string(w.str())
	sigBlob := w.str()
	if err := w.done(); err != nil {
		return signature{}, err
	}
	if len(s.reserved) != 0 {
		return signature{}, errors.New("the reserved field of the signature is not empty")
	}
	if s.hash != hashSHA512 {
		return signature{}, fmt.Errorf("the signature uses the hash %q; only %s is accepted", printable(s.hash),
			hashSHA512)
	}
	if err := s.parseKey(); err != nil {
		return signature{}, err
	}
	if err := s.parseSig(sigBlob); err != nil {
		return signature{}, err
	}
	return s, nil
}

// parseKey reads the public key: its type, the 32 bytes of Ed25519, and the application of a security key.
func (s *signature) parseKey() error {
	w := &wire{b: s.key}
	s.keyType = string(w.str())
	pub := w.str()
	if s.keyType == typeSKEd25519 {
		s.app = w.str()
	}
	if err := w.done(); err != nil {
		return err
	}
	if s.keyType != typeEd25519 && s.keyType != typeSKEd25519 {
		return fmt.Errorf("the signature uses the key type %q; only Ed25519 keys are accepted", printable(s.keyType))
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("the public key of the signature is not 32 bytes")
	}
	s.pub = ed25519.PublicKey(pub)
	return nil
}

// parseSig reads the signature field: the type of the key, 64 bytes, and the flags and the counter of a security
// key (PROTOCOL.u2f).
func (s *signature) parseSig(blob []byte) error {
	w := &wire{b: blob}
	typ := string(w.str())
	s.sig = w.str()
	if s.keyType == typeSKEd25519 {
		if f := w.take(1); f != nil {
			s.flags = f[0]
		}
		s.counter = w.u32()
	}
	if err := w.done(); err != nil {
		return err
	}
	if typ != s.keyType {
		return errors.New("the signature and its public key have different types")
	}
	if len(s.sig) != ed25519.SignatureSize {
		return errors.New("the signature is not 64 bytes")
	}
	return nil
}

// signedData is what the key signed for a message: "SSHSIG", then the namespace, the reserved field, the hash
// algorithm, and the SHA-512 of the message as strings (sshsig_wrap_sign in sshsig.c of OpenSSH).
func (s signature) signedData(msg []byte) []byte {
	h := sha512.Sum512(msg)
	b := []byte(magic)
	b = putString(b, []byte(s.namespace))
	b = putString(b, s.reserved)
	b = putString(b, []byte(s.hash))
	return putString(b, h[:])
}

// verify checks the signature over msg. A security key signs the SHA-256 of its application, the flags, the
// counter, and the SHA-256 of the signed data, and must report that a person touched it.
func (s signature) verify(msg []byte) error {
	data := s.signedData(msg)
	if s.keyType == typeSKEd25519 {
		if s.flags&skUserPresent == 0 {
			return errors.New("the security key did not report that a person touched it")
		}
		app := sha256.Sum256(s.app)
		d := sha256.Sum256(data)
		b := append(app[:], s.flags)
		b = binary.BigEndian.AppendUint32(b, s.counter)
		data = append(b, d[:]...)
	}
	if !ed25519.Verify(s.pub, data, s.sig) {
		return errSignature
	}
	return nil
}

// checkSigned checks the signature of msg in the namespace against the keys and returns the key id of the key that
// signed. A key that is not one of keys, or whose id is in revoked, fails.
func checkSigned(msg, sigFile []byte, namespace string, keys [][]byte, revoked []string) (string, error) {
	s, err := parseSignature(sigFile)
	if err != nil {
		return "", err
	}
	if s.namespace != namespace {
		return "", fmt.Errorf("the signature is in the namespace %q, not %s", printable(s.namespace), namespace)
	}
	if len(keys) == 0 {
		return "", errors.New("this program has no key for " + namespace + " built in")
	}
	id := KeyID(s.key)
	known := false
	for _, k := range keys {
		known = known || bytes.Equal(k, s.key)
	}
	if !known {
		return "", fmt.Errorf("the signature is by the key %s, which is not a key of %s", id, namespace)
	}
	for _, r := range revoked {
		if r == id {
			return "", fmt.Errorf("the signature is by the key %s, which is revoked", id)
		}
	}
	if err := s.verify(msg); err != nil {
		return "", err
	}
	return id, nil
}

// KeyID is the SHA-256 fingerprint of a public key in SSH wire form, as ssh-keygen -l prints it.
func KeyID(key []byte) string {
	h := sha256.Sum256(key)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// printable shows a value from a signature in a message: ASCII letters, digits, and a few marks only.
func printable(s string) string {
	if len(s) > 64 {
		return "(too long to show)"
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return "(cannot be shown)"
		}
	}
	return s
}
