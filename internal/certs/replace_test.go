// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestReplace(t *testing.T) {
	old, dir, clock := newTestCA(t)
	oldKey, err := os.ReadFile(filepath.Join(dir, keyFileName))
	if err != nil {
		t.Fatal(err)
	}
	ca, kept, err := Replace(dir, []string{"mirror.example"}, Options{Now: clock.now})
	if err != nil {
		t.Fatal(err)
	}
	if kept != "old-20300301T120000Z" || !ca.Created() || ca.Fingerprint() == old.Fingerprint() {
		t.Fatalf("Replace = %s, kept %q", ca, kept)
	}
	if !slices.Equal(ca.issuer.PermittedDNSDomains, []string{"mirror.example"}) ||
		!slices.Equal(ca.cert.PermittedDNSDomains, []string{"mirror.example"}) {
		t.Error("the new CA is not limited to the new names")
	}
	backup := filepath.Join(dir, kept)
	if got, err := os.ReadFile(filepath.Join(backup, keyFileName)); err != nil || !bytes.Equal(got, oldKey) {
		t.Errorf("the old key is not kept: %v", err)
	}
	if err := checkDirAt(backup); err != nil {
		t.Errorf("the folder of the old CA is not private: %v", err)
	}
	if again, err := Load(dir, Options{Now: clock.now}); err != nil || again.Fingerprint() != ca.Fingerprint() {
		t.Errorf("a start after Replace loads another CA: %v", err)
	}
	// A second replace in the same second finds the folder of the first.
	_, _, err = Replace(dir, []string{"mirror.example"}, Options{Now: clock.now})
	if !errors.Is(err, os.ErrExist) {
		t.Errorf("a second Replace in the same second: %v", err)
	}
}

func TestReplaceStates(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "ca")
	ca, kept, err := Replace(empty, defaultNames, Options{Now: newClock().now})
	if err != nil || kept != "" || !ca.Created() {
		t.Errorf("Replace in an empty folder = %v, kept %q, %v", ca, kept, err)
	}
	// A part of an old CA, which no start loads, is moved away as well.
	_, dir, clock := newTestCA(t)
	remove(t, filepath.Join(dir, certFileName))
	if _, err := Load(dir, Options{Now: clock.now}); err == nil {
		t.Fatal("a CA without ca.crt loaded")
	}
	if _, kept, err := Replace(dir, defaultNames, Options{Now: clock.now}); err != nil || kept == "" {
		t.Fatalf("Replace of a part of a CA: kept %q, %v", kept, err)
	}
	_, _, err = Replace(dir, []string{"*.example"}, Options{Now: clock.now})
	wantErr(t, err, "is a wildcard")
	file := filepath.Join(t.TempDir(), "file")
	write(t, file, nil)
	_, _, err = Replace(file, defaultNames, Options{})
	wantErr(t, err, "certs: CA folder: ")
}

func TestStolenKeyCannotSignAnotherCA(t *testing.T) {
	// The thief of ca.key signs an intermediate of their own without constraints, and a certificate for any name
	// below it. The intermediate of mirror may sign no CA (path length 0), so clients refuse the chain.
	ca, _, clock := newTestCA(t)
	subKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sub := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "thief"},
		NotBefore: ca.issuer.NotBefore, NotAfter: ca.issuer.NotAfter, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, sub, ca.issuer, &subKey.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	subCert, _ := x509.ParseCertificate(der)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(4), NotBefore: sub.NotBefore, NotAfter: sub.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}}
	der, err = x509.CreateCertificate(rand.Reader, leafTmpl, subCert, &leafKey.PublicKey, subKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(ca.issuer)
	intermediates.AddCert(subCert)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: poolOf(ca), Intermediates: intermediates, DNSName: "localhost",
		CurrentTime: clock.now()})
	if err == nil {
		t.Error("a client accepted a certificate from an intermediate that the stolen key signed")
	}
}

func TestServerSendsTheIntermediate(t *testing.T) {
	ca, srv, _ := newTestServer(t, defaultNames)
	cert, err := srv.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Certificate) != 2 || !bytes.Equal(cert.Certificate[1], ca.issuer.Raw) {
		t.Errorf("the chain has %d certificates, want the server certificate and the intermediate",
			len(cert.Certificate))
	}
}
