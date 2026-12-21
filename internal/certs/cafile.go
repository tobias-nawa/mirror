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

// parseCA parses the three CA files and checks that they form a CA that is valid at now: a root certificate that
// signs itself, an intermediate certificate that the root signs, and the key of the intermediate.
func parseCA(rootPEM, issuerPEM, keyPEM []byte, now time.Time) (root, issuer *x509.Certificate, key *ecdsa.PrivateKey,
	err error) {
	if root, err = parseCert(rootPEM, certFileName); err != nil {
		return nil, nil, nil, err
	}
	if issuer, err = parseCert(issuerPEM, issuerFileName); err != nil {
		return nil, nil, nil, err
	}
	if key, err = parseKey(keyPEM); err != nil {
		return nil, nil, nil, err
	}
	if err := checkCA(root, root, certFileName, now); err != nil {
		return nil, nil, nil, err
	}
	if err := checkCA(issuer, root, issuerFileName, now); err != nil {
		return nil, nil, nil, err
	}
	if err := checkLevels(root, issuer); err != nil {
		return nil, nil, nil, err
	}
	if pub, ok := issuer.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, nil, nil, fmt.Errorf("certs: %s and %s do not belong together; restore the CA files from a backup",
			issuerFileName, keyFileName)
	}
	return root, issuer, key, nil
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

func parseCert(data []byte, name string) (*x509.Certificate, error) {
	der, err := decodeOne(data, pemCert, name)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certs: %s: %w; restore the file from a backup", name, err)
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

// checkCA checks that cert, read from the file name, is a CA certificate that parent signs, that is valid at now,
// and that limits the names it may sign for.
func checkCA(cert, parent *x509.Certificate, name string, now time.Time) error {
	if !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("certs: %s: not a CA certificate that may sign certificates; "+
			"restore the file from a backup", name)
	}
	if err := cert.CheckSignatureFrom(parent); err != nil {
		signer := certFileName
		if cert == parent {
			signer = "its own key"
		}
		return fmt.Errorf("certs: %s: not signed by %s: %w; restore the CA files from a backup", name, signer, err)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		len(cert.UnknownExtKeyUsage) != 0 {
		return fmt.Errorf("certs: %s: the certificate may sign for other purposes than TLS servers; %s", name,
			newCAHint)
	}
	if err := checkConstrained(cert, name); err != nil {
		return err
	}
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("certs: %s: valid only from %s; check the clock of this host",
			name, cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("certs: %s: the CA expired on %s; run \"mirror certs new-ca\" to create a new CA, and "+
			"give every client the new ca.crt", name, cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// checkLevels checks the two levels that create writes: a root that signs itself and may sign one level of CA below
// it, an intermediate with another name and key that may sign no CA, and the same name constraints in both. Any
// other form is not a CA of mirror, and a root without the limit of path length 1 could sign a second intermediate.
func checkLevels(root, issuer *x509.Certificate) error {
	if !bytes.Equal(root.RawSubject, root.RawIssuer) || root.MaxPathLen != 1 || root.MaxPathLenZero {
		return fmt.Errorf("certs: %s: not a root certificate that signs itself with path length 1; %s", certFileName,
			newCAHint)
	}
	if bytes.Equal(issuer.RawSubject, issuer.RawIssuer) || !bytes.Equal(issuer.RawIssuer, root.RawSubject) ||
		bytes.Equal(issuer.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo) || issuer.MaxPathLen != 0 ||
		!issuer.MaxPathLenZero {
		return fmt.Errorf("certs: %s: not an intermediate certificate below %s with path length 0; %s",
			issuerFileName, certFileName, newCAHint)
	}
	if !limitsOf(root).equal(limitsOf(issuer)) {
		return fmt.Errorf("certs: %s and %s limit different names; %s", certFileName, issuerFileName, newCAHint)
	}
	return nil
}
