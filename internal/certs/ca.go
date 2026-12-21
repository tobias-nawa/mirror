// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package certs holds the certificate authority (CA) of mirror. It creates the CA key and the CA certificate at the
// first start, loads them later, and issues and renews the server certificate for the names clients use. The CA key
// never leaves this package: no exported function or field returns it.
package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"path/filepath"
	"time"
)

// File names in the CA folder (docs/use/config-reference.md, tls.ca_dir).
const (
	certFileName = "ca.crt"
	keyFileName  = "ca.key"
)

const (
	// caYears is the life of the CA certificate. The CA certificate is the one file that every client trusts, so a new
	// one means work on every client; the key that signs with it stays on the host. Ten years keeps that work rare.
	caYears = 10

	// backdate moves NotBefore into the past, so a client whose clock is up to one hour behind accepts a certificate
	// that was just issued.
	backdate = time.Hour
)

// ErrNotFound is returned by Load when the CA folder holds neither the CA certificate nor the CA key.
var ErrNotFound = errors.New("certs: no CA in this folder")

// Options changes how a CA is loaded and how it issues certificates. The zero value is ready to use.
type Options struct {
	// Now returns the current time. When nil, the CA uses time.Now. Tests set it to move the clock.
	Now func() time.Time
}

func (o Options) clock() func() time.Time {
	if o.Now == nil {
		return time.Now
	}
	return o.Now
}

// CA is the certificate authority of mirror, loaded from its folder. It is safe for concurrent use.
type CA struct {
	key      *ecdsa.PrivateKey
	cert     *x509.Certificate
	certPEM  []byte
	certPath string
	created  bool
	now      func() time.Time
}

// LoadOrCreate loads the CA from dir. When dir holds neither ca.crt nor ca.key, it creates dir with mode 0700 if
// needed, then a new CA key and a CA certificate that may sign only for names, and loads them. names follow the
// rules of NewServer and are checked also when the CA exists. Every other state of the folder is an error. It holds
// a lock on dir throughout, so starts at the same time all get the same CA, and it never replaces a CA file.
func LoadOrCreate(dir string, names []string, opts Options) (*CA, error) {
	set, err := parseNames(names)
	if err != nil {
		return nil, err
	}
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	unlock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	ca, err := Load(dir, opts)
	if !errors.Is(err, ErrNotFound) {
		return ca, err
	}
	if err := create(dir, set, opts.clock()().Round(0)); err != nil {
		return nil, err
	}
	// Loading what was written checks the files on disk.
	ca, err = Load(dir, opts)
	if err != nil {
		return nil, err
	}
	ca.created = true
	return ca, nil
}

// Load loads the CA from dir. It returns an error that wraps ErrNotFound when dir is missing or holds neither
// ca.crt nor ca.key. It fails when one file is there without the other, when the key is not private to the user
// mirror runs as, when the key does not belong to the certificate, when the CA certificate is not valid now, and
// when it does not limit the names it may sign for.
// Load takes no lock: during a first start it may see the key without the certificate, and fails.
func Load(dir string, opts Options) (*CA, error) {
	now := opts.clock()
	if err := checkDirAt(dir); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, certFileName)
	keyPath := filepath.Join(dir, keyFileName)
	if err := checkPair(certPath, keyPath); err != nil {
		return nil, err
	}
	certPEM, err := readFile(certPath, certFileName, false)
	if err != nil {
		return nil, err
	}
	keyPEM, err := readFile(keyPath, keyFileName, true)
	if err != nil {
		return nil, err
	}
	cert, key, err := parseCA(certPEM, keyPEM, now().Round(0))
	if err != nil {
		return nil, err
	}
	return &CA{key: key, cert: cert, certPEM: certPEM, certPath: certPath, now: now}, nil
}

// checkPair fails when only one of the two files exists: a new CA must not replace half of an old one.
func checkPair(certPath, keyPath string) error {
	certExists, err := exists(certPath, certFileName)
	if err != nil {
		return err
	}
	keyExists, err := exists(keyPath, keyFileName)
	if err != nil {
		return err
	}
	switch {
	case !certExists && !keyExists:
		return ErrNotFound
	case !keyExists:
		return errors.New("certs: ca.crt exists without ca.key, so mirror cannot sign with this CA; " +
			"restore ca.key from a backup")
	case !certExists:
		return errors.New("certs: ca.key exists without ca.crt; restore ca.crt from a backup, " +
			"or move ca.key away to create a new CA that every client must trust again")
	}
	return nil
}

// create writes a new CA key and a self-signed CA certificate for names to dir.
func create(dir string, names nameSet, now time.Time) error {
	// ECDSA with P-256: the TLS stacks of every planned package client and of the browsers accept it, and it is the
	// curve that TLS 1.3 requires implementations to support (RFC 8446, section 9.1).
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("certs: create the CA key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		// The serial in the name tells the CAs of two mirrors apart in a trust store.
		Subject:               pkix.Name{CommonName: "mirror CA " + fmt.Sprintf("%032x", serial)[:8]},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.AddDate(caYears, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		// The CA signs only server certificates, never another CA.
		MaxPathLenZero: true,
		KeyUsage:       x509.KeyUsageCertSign,
	}
	constrain(tmpl, names)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("certs: create the CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("certs: encode the CA key: %w", err)
	}
	// The key goes first: a start that stops between the two writes leaves a key without a certificate, which no
	// client can have been given yet.
	if err := writeNew(dir, keyFileName, pem.EncodeToMemory(&pem.Block{Type: pemKey, Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return writeNew(dir, certFileName, pem.EncodeToMemory(&pem.Block{Type: pemCert, Bytes: der}), 0o644)
}

// newSerial returns a positive serial number with 128 random bits; RFC 5280, section 4.1.2.2, allows up to 20 octets
// and the CA/Browser Forum Baseline Requirements, section 7.1, ask for at least 64 random bits.
func newSerial() (*big.Int, error) {
	buf := make([]byte, 16)
	for {
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return nil, fmt.Errorf("certs: create a serial number: %w", err)
		}
		// Zero is not a positive serial number. The chance is 2^-128, but the check costs nothing.
		if n := new(big.Int).SetBytes(buf); n.Sign() > 0 {
			return n, nil
		}
	}
}

// Created reports whether LoadOrCreate created this CA, so the start can say so.
func (c *CA) Created() bool { return c.created }

// CertPath returns the path of the CA certificate, the file that clients get.
func (c *CA) CertPath() string { return c.certPath }

// CertificatePEM returns a copy of the CA certificate in PEM, as it is in ca.crt. It is public.
func (c *CA) CertificatePEM() []byte { return append([]byte(nil), c.certPEM...) }

// Fingerprint returns the SHA-256 fingerprint of the CA certificate as lowercase hex without separators.
func (c *CA) Fingerprint() string {
	sum := sha256.Sum256(c.cert.Raw)
	return hex.EncodeToString(sum[:])
}

// NotAfter returns the end of the validity of the CA certificate.
func (c *CA) NotAfter() time.Time { return c.cert.NotAfter }

// String returns the fingerprint of the CA and never the key.
func (c *CA) String() string {
	if c == nil {
		return "certs.CA(nil)"
	}
	return "certs.CA(sha256:" + c.Fingerprint() + ", key redacted)"
}

// GoString is String, so %#v does not print the key.
func (c *CA) GoString() string { return c.String() }

// Format prints String for every verb, so no verb prints the key.
func (c *CA) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// MarshalJSON writes the fingerprint and never the key.
func (c *CA) MarshalJSON() ([]byte, error) {
	if c == nil {
		return []byte("null"), nil
	}
	return json.Marshal(struct {
		Fingerprint string `json:"fingerprint"`
	}{c.Fingerprint()})
}
