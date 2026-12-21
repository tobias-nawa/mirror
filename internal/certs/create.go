// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"time"
)

// defaultRandom is the source of the serial numbers.
var defaultRandom io.Reader = rand.Reader

// The functions that only fail when the system does, such as a source of random numbers that breaks, are variables,
// so tests reach the paths that handle the failure.
var (
	generateKey = func() (*ecdsa.PrivateKey, error) {
		// ECDSA with P-256: the TLS stacks of every planned package client and of the browsers accept it, and it is
		// the curve that TLS 1.3 requires implementations to support (RFC 8446, section 9.1).
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	random            = defaultRandom
	createCertificate = x509.CreateCertificate
	parseCertificate  = x509.ParseCertificate
	encodePKCS8       = x509.MarshalPKCS8PrivateKey
)

// create writes a new CA for names to dir: the root certificate, the intermediate certificate, and the key of the
// intermediate. Both certificates carry the same name constraints. Java clients ignore the constraints of the
// certificate they trust and apply those of an intermediate, so the server certificates come from the intermediate.
// The key of the root signs the two certificates and is then dropped: no file holds it, so nobody can steal it and
// sign another intermediate without the constraints (decision 0073).
func create(dir string, names nameSet, now time.Time) error {
	rootKey, err := newKey("root")
	if err != nil {
		return err
	}
	issuerKey, err := newKey("intermediate")
	if err != nil {
		return err
	}
	root, err := caTemplate(names, now, "mirror CA ")
	if err != nil {
		return err
	}
	// The root signs the intermediate, and the intermediate signs only server certificates (RFC 5280, section
	// 4.2.1.9).
	root.MaxPathLen = 1
	rootDER, err := createCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		return fmt.Errorf("certs: create the CA certificate: %w", err)
	}
	rootCert, err := parseCertificate(rootDER)
	if err != nil {
		return fmt.Errorf("certs: read the new CA certificate: %w", err)
	}
	issuer, err := caTemplate(names, now, "mirror CA issuer ")
	if err != nil {
		return err
	}
	issuer.MaxPathLenZero = true
	issuerDER, err := createCertificate(rand.Reader, issuer, rootCert, &issuerKey.PublicKey, rootKey)
	if err != nil {
		return fmt.Errorf("certs: create the intermediate certificate: %w", err)
	}
	keyDER, err := encodePKCS8(issuerKey)
	if err != nil {
		return fmt.Errorf("certs: encode the CA key: %w", err)
	}
	// The key goes first and the root last: a start that stops in between leaves files without ca.crt, which no
	// client can have been given yet.
	files := []struct {
		name string
		typ  string
		der  []byte
		perm fs.FileMode
	}{
		{keyFileName, pemKey, keyDER, 0o600},
		{issuerFileName, pemCert, issuerDER, 0o644},
		{certFileName, pemCert, rootDER, 0o644},
	}
	for _, f := range files {
		if err := writeNew(dir, f.name, pem.EncodeToMemory(&pem.Block{Type: f.typ, Bytes: f.der}), f.perm); err != nil {
			return err
		}
	}
	return nil
}

// newKey creates an ECDSA key with P-256.
func newKey(what string) (*ecdsa.PrivateKey, error) {
	key, err := generateKey()
	if err != nil {
		return nil, fmt.Errorf("certs: create the %s key: %w", what, err)
	}
	return key, nil
}

// caTemplate returns the template of a CA certificate for names, valid for caYears from now. The first 8 hex digits
// of the serial end the common name, so the CAs of two mirrors differ in a trust store.
func caTemplate(names nameSet, now time.Time, name string) (*x509.Certificate, error) {
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name + fmt.Sprintf("%032x", serial)[:8]},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.AddDate(caYears, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		// Name constraints limit only certificates for names. The purpose serverAuth limits the uses without a name
		// too: clients refuse a certificate below this CA for S/MIME, code signing, or client authentication
		// (decision 0073).
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	constrain(tmpl, names)
	return tmpl, nil
}
