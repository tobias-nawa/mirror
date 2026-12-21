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
	"time"
)

func TestReplace(t *testing.T) {
	old, dir, clock := newTestCA(t)
	oldIssuer, err := os.ReadFile(filepath.Join(dir, issuerFileName))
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
	checkKept(t, backup, map[string][]byte{certFileName: old.CertificatePEM(), issuerFileName: oldIssuer})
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
	// A folder with only the old key: Replace deletes it and keeps no folder.
	_, dir2, clock2 := newTestCA(t)
	remove(t, filepath.Join(dir2, certFileName))
	remove(t, filepath.Join(dir2, issuerFileName))
	if _, kept, err := Replace(dir2, defaultNames, Options{Now: clock2.now}); err != nil || kept != "" {
		t.Fatalf("Replace of a lone key: kept %q, %v", kept, err)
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

// TestOpenHoldsTheFolder checks that a CA from Open keeps the lock until Close: Replace and CheckFree refuse, and a
// second start waits and fails, while a CA from LoadOrCreate holds nothing after the call.
func TestOpenHoldsTheFolder(t *testing.T) {
	_, dir, clock := newTestCA(t)
	if err := CheckFree(dir); err != nil {
		t.Fatalf("CheckFree after LoadOrCreate: %v", err)
	}
	ca, err := Open(dir, defaultNames, Options{Now: clock.now})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckFree(dir); !errors.Is(err, ErrInUse) {
		t.Errorf("CheckFree while open = %v", err)
	}
	if _, _, err := Replace(dir, defaultNames, Options{Now: clock.now}); !errors.Is(err, ErrInUse) {
		t.Errorf("Replace while open = %v", err)
	}
	shortWait(t)
	_, err = Open(dir, defaultNames, Options{Now: clock.now})
	wantErr(t, err, "another mirror has held the CA folder")
	if err := errors.Join(ca.Close(), ca.Close()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Replace(dir, defaultNames, Options{Now: clock.now}); err != nil {
		t.Errorf("Replace after Close: %v", err)
	}
	if err := CheckFree(filepath.Join(dir, "missing")); err != nil {
		t.Errorf("CheckFree of a missing folder: %v", err)
	}
	wantErr(t, CheckFree(filepath.Join(dir, certFileName)), "certs: CA folder: the path is not a folder")
	if _, err := Open(dir, nil, Options{}); err == nil {
		t.Error("Open without names: no error")
	}
}

// shortWait lets a start wait 50 ms for the lock, so a test need not wait 10 seconds.
func shortWait(t *testing.T) {
	wait := lockWait
	lockWait = 50 * time.Millisecond
	t.Cleanup(func() { lockWait = wait })
}

// checkKept checks that the folder of an old CA holds exactly the old certificates: the clients may still trust them,
// and the old key is deleted.
func checkKept(t *testing.T, backup string, want map[string][]byte) {
	t.Helper()
	entries, err := os.ReadDir(backup)
	if err != nil || len(entries) != len(want) {
		t.Errorf("the folder of the old CA holds %d files, want %d: %v", len(entries), len(want), err)
	}
	for name, data := range want {
		if got, err := os.ReadFile(filepath.Join(backup, name)); err != nil || !bytes.Equal(got, data) {
			t.Errorf("the old %s is not kept: %v", name, err)
		}
	}
}
