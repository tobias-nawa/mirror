// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"
)

// PEM block types of the two CA files (RFC 7468, sections 5 and 10).
const (
	pemCert = "CERTIFICATE"
	pemKey  = "PRIVATE KEY"
)

// parseCA parses both CA files and checks that they form a CA that is valid at now.
func parseCA(certPEM, keyPEM []byte, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cert, err := parseCert(certPEM)
	if err != nil {
		return nil, nil, err
	}
	key, err := parseKey(keyPEM)
	if err != nil {
		return nil, nil, err
	}
	if err := checkCA(cert, key, now); err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

// decodeOne returns the content of the one PEM block in data. Anything else in the file is an error, so a file that
// was damaged or that holds a second certificate is never half read.
func decodeOne(data []byte, wantType, name string) ([]byte, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("certs: %s: no PEM block found; the file is damaged, restore it from a backup", name)
	}
	if block.Type != wantType {
		return nil, fmt.Errorf("certs: %s: PEM block is %q, want %q; restore the file from a backup",
			name, block.Type, wantType)
	}
	// Headers mark an encrypted key in the old OpenSSL format; mirror writes none.
	if len(block.Headers) != 0 {
		return nil, fmt.Errorf("certs: %s: PEM block has headers; mirror reads only the unencrypted file it wrote", name)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("certs: %s: data after the first PEM block; the file must hold exactly one", name)
	}
	return block.Bytes, nil
}

func parseCert(data []byte) (*x509.Certificate, error) {
	der, err := decodeOne(data, pemCert, certFileName)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certs: %s: %w; restore the file from a backup", certFileName, err)
	}
	return cert, nil
}

// parseKey returns the CA key. Errors never include the content of the file.
func parseKey(data []byte) (*ecdsa.PrivateKey, error) {
	der, err := decodeOne(data, pemKey, keyFileName)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("certs: %s: not a PKCS #8 private key; restore the file from a backup", keyFileName)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("certs: %s: not an ECDSA P-256 key, the only kind mirror creates; "+
			"restore the file from a backup", keyFileName)
	}
	return key, nil
}

// checkCA checks that cert is a self-signed CA certificate for key that is valid at now and limits the names it
// may sign for.
func checkCA(cert *x509.Certificate, key *ecdsa.PrivateKey, now time.Time) error {
	if !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("certs: %s: not a CA certificate that may sign certificates; "+
			"restore the file from a backup", certFileName)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return fmt.Errorf("certs: %s and %s do not belong together; restore the pair from a backup",
			certFileName, keyFileName)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return fmt.Errorf("certs: %s: not signed by its own key: %w; restore the file from a backup", certFileName, err)
	}
	if err := checkConstrained(cert); err != nil {
		return err
	}
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("certs: %s: valid only from %s; check the clock of this host",
			certFileName, cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("certs: %s: the CA certificate expired on %s; move ca.crt and ca.key away to create "+
			"a new CA, and give every client the new ca.crt", certFileName, cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}
