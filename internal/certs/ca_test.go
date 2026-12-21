// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestFirstStart(t *testing.T) {
	ca, dir, _ := newTestCA(t)
	if !ca.Created() {
		t.Error("Created() = false on the first start")
	}
	if want := filepath.Join(dir, certFileName); ca.CertPath() != want {
		t.Errorf("CertPath() = %q, want %q", ca.CertPath(), want)
	}
	onDisk, err := os.ReadFile(filepath.Join(dir, certFileName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, ca.CertificatePEM()) {
		t.Error("CertificatePEM() differs from ca.crt")
	}
	block, _ := pem.Decode(onDisk)
	sum := sha256.Sum256(block.Bytes)
	if want := hex.EncodeToString(sum[:]); ca.Fingerprint() != want {
		t.Errorf("Fingerprint() = %q, want %q", ca.Fingerprint(), want)
	}
	cert := ca.cert
	checkCACert(t, certFileName, cert, 1)
	checkCACert(t, issuerFileName, ca.issuer, 0)
	if !ca.NotAfter().Equal(cert.NotAfter) || ca.key.Curve != elliptic.P256() {
		t.Error("the CA ends before its certificates, or its key is not P-256")
	}
	if err := ca.issuer.CheckSignatureFrom(cert); err != nil {
		t.Errorf("the root does not sign the intermediate: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, issuerFileName)); err != nil {
		t.Error(err)
	}
	// A second CA gets another serial and so another name in a trust store.
	other, _, _ := newTestCA(t)
	if other.cert.Subject.CommonName == cert.Subject.CommonName || other.Fingerprint() == ca.Fingerprint() {
		t.Error("two CAs share a name or a fingerprint")
	}
}

// checkCACert checks a certificate of a new CA, with the longest path of CA certificates it may sign below it.
func checkCACert(t *testing.T, name string, cert *x509.Certificate, pathLen int) {
	t.Helper()
	checks := []struct {
		name string
		ok   bool
	}{
		{"is a CA", cert.IsCA && cert.BasicConstraintsValid},
		{"path length", cert.MaxPathLen == pathLen && (pathLen != 0 || cert.MaxPathLenZero)},
		{"only signs certificates", cert.KeyUsage == x509.KeyUsageCertSign},
		// TestConstraintsOfANewCA checks the constraints themselves.
		{"limited to its names", checkConstrained(cert, name) == nil},
		{"ECDSA P-256", cert.PublicKeyAlgorithm == x509.ECDSA},
		{"valid for 10 years", cert.NotAfter.Equal(start.AddDate(10, 0, 0).Truncate(time.Second))},
		{"backdated one hour", cert.NotBefore.Equal(start.Add(-time.Hour))},
		{"serial has at most 128 bits", cert.SerialNumber.Sign() > 0 && cert.SerialNumber.BitLen() <= 128},
	}
	for _, c := range checks {
		if !c.ok {
			t.Errorf("%s: %s: no", name, c.name)
		}
	}
}

func TestSecondStartLoadsTheSameCA(t *testing.T) {
	first, dir, clock := newTestCA(t)
	clock.add(365 * 24 * time.Hour)
	loadOrCreate := func(dir string, opts Options) (*CA, error) { return LoadOrCreate(dir, defaultNames, opts) }
	for name, load := range map[string]func(string, Options) (*CA, error){"LoadOrCreate": loadOrCreate, "Load": Load} {
		second, err := load(dir, Options{Now: clock.now})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if second.Created() {
			t.Errorf("%s: Created() = true for a CA that existed", name)
		}
		if second.Fingerprint() != first.Fingerprint() || !second.key.Equal(first.key) {
			t.Errorf("%s: loaded another CA", name)
		}
	}
}

func TestLoadWithoutCA(t *testing.T) {
	// t.TempDir may give group and others rights, which a CA folder must not have.
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"empty folder": empty, "missing folder": filepath.Join(empty, "ca")} {
		if _, err := Load(dir, Options{}); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: got %v, want ErrNotFound", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(empty, "ca")); !errors.Is(err, os.ErrNotExist) {
		t.Error("Load created the folder")
	}
}

func TestDefaultClock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	ca, err := LoadOrCreate(dir, defaultNames, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(ca.NotAfter()); d < 9*365*24*time.Hour {
		t.Errorf("CA created with the real clock expires in %v", d)
	}
}

// writePEM replaces a file in the CA folder with one PEM block.
func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// signCert writes to path a certificate for the public key of key, built from tmpl and signed by parent.
func signCert(t *testing.T, path string, tmpl, parent *x509.Certificate, key *ecdsa.PrivateKey, signer any) {
	t.Helper()
	tmpl.SerialNumber = big.NewInt(1)
	tmpl.NotBefore, tmpl.NotAfter = start.Add(-time.Hour), start.AddDate(1, 0, 0)
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, path, pemCert, der)
}

func pkcs8(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestLoadFailures(t *testing.T) {
	_, otherDir, _ := newTestCA(t)
	otherKey, err := os.ReadFile(filepath.Join(otherDir, keyFileName))
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	runLoadFailures(t, []loadFailure{
		{"certificates without key", func(t *testing.T, e env) { remove(t, e.keyPath) },
			"holds ca.crt and ca-issuer.crt without ca.key"},
		{"key without certificates", func(t *testing.T, e env) { remove(t, e.certPath); remove(t, e.issuerPath) },
			"holds ca.key without ca.crt and ca-issuer.crt"},
		{"key of another CA", func(t *testing.T, e env) { write(t, e.keyPath, otherKey) }, "do not belong together"},
		{"damaged certificate", func(t *testing.T, e env) { write(t, e.certPath, []byte("damaged")) }, "ca.crt: no PEM block"},
		{"damaged key", func(t *testing.T, e env) { write(t, e.keyPath, nil) }, "ca.key: no PEM block"},
		{"damaged certificate content", func(t *testing.T, e env) { writePEM(t, e.certPath, pemCert, []byte{1, 2}) },
			"ca.crt: x509:"},
		{"damaged key content", func(t *testing.T, e env) { writePEM(t, e.keyPath, pemKey, []byte{1, 2}) },
			"not a PKCS #8 private key"},
		{"certificate in the key file", func(t *testing.T, e env) { write(t, e.keyPath, e.ca.CertificatePEM()) },
			`ca.key: PEM block is "CERTIFICATE"`},
		{"encrypted key", func(t *testing.T, e env) {
			block := &pem.Block{Type: pemKey, Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: []byte{1}}
			write(t, e.keyPath, pem.EncodeToMemory(block))
		}, "PEM block has headers"},
		{"two certificates", func(t *testing.T, e env) {
			write(t, e.certPath, append(e.ca.CertificatePEM(), e.ca.CertificatePEM()...))
		},
			"data after the first PEM block"},
		{"Ed25519 key", func(t *testing.T, e env) { writePEM(t, e.keyPath, pemKey, pkcs8(t, edKey)) }, "not an ECDSA P-256 key"},
		{"P-384 key", func(t *testing.T, e env) { writePEM(t, e.keyPath, pemKey, pkcs8(t, p384)) }, "not an ECDSA P-256 key"},
		{"server certificate", func(t *testing.T, e env) {
			signCert(t, e.certPath, &x509.Certificate{Subject: pkix.Name{CommonName: "x"}}, nil, e.ca.key, e.ca.key)
		}, "not a CA certificate"},
		{"CA that may not sign", func(t *testing.T, e env) {
			tmpl := &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
			signCert(t, e.certPath, tmpl, nil, e.ca.key, e.ca.key)
		}, "not a CA certificate"},
		{"signed by another key", func(t *testing.T, e env) {
			tmpl := &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
			signCert(t, e.certPath, tmpl, nil, e.ca.key, p384)
		}, "not signed by its own key"},
		{"expired", func(t *testing.T, e env) { e.clock.add(10*365*24*time.Hour + 4*24*time.Hour) }, "expired on"},
		{"not valid yet", func(t *testing.T, e env) { e.clock.add(-2 * time.Hour) }, "valid only from"},
		{"certificate too large", func(t *testing.T, e env) { write(t, e.certPath, make([]byte, maxFileSize+1)) },
			"larger than 65536 bytes"},
		{"certificate is a folder", func(t *testing.T, e env) {
			remove(t, e.certPath)
			if err := os.Mkdir(e.certPath, 0o700); err != nil {
				t.Fatal(err)
			}
		}, "ca.crt: not a regular file"},
	})
}

func TestLoadFailuresOfTheIntermediate(t *testing.T) {
	other, _, _ := newTestCA(t)
	runLoadFailures(t, []loadFailure{
		{"no intermediate", func(t *testing.T, e env) { remove(t, e.issuerPath) },
			`without ca-issuer.crt: a CA with one level, which this version of mirror does not use; run "mirror certs new-ca"`},
		{"no intermediate and no key", func(t *testing.T, e env) { remove(t, e.issuerPath); remove(t, e.keyPath) },
			"holds ca.crt without ca-issuer.crt and ca.key; restore"},
		{"intermediate of another CA", func(t *testing.T, e env) { write(t, e.issuerPath, issuerPEMOf(other)) },
			"ca-issuer.crt: not signed by ca.crt"},
		{"damaged intermediate", func(t *testing.T, e env) { write(t, e.issuerPath, []byte("x")) },
			"ca-issuer.crt: no PEM block"},
		{"root in place of the intermediate", func(t *testing.T, e env) { write(t, e.issuerPath, e.ca.CertificatePEM()) },
			"ca-issuer.crt: not an intermediate certificate below ca.crt"},
	})
}

// env is a CA folder that a case of a failed load damages.
type env struct {
	ca                            *CA
	certPath, issuerPath, keyPath string
	clock                         *fakeClock
}

type loadFailure struct {
	name  string
	setup func(t *testing.T, e env)
	want  string
}

// runLoadFailures damages a new CA folder for each case and checks that a start fails with the message of the case
// and changes nothing in the folder.
func runLoadFailures(t *testing.T, cases []loadFailure) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ca, dir, clock := newTestCA(t)
			e := env{ca: ca, certPath: filepath.Join(dir, certFileName), issuerPath: filepath.Join(dir, issuerFileName),
				keyPath: filepath.Join(dir, keyFileName), clock: clock}
			c.setup(t, e)
			before := snapshot(t, dir)
			_, err := LoadOrCreate(dir, defaultNames, Options{Now: clock.now})
			wantErr(t, err, c.want)
			if after := snapshot(t, dir); after != before {
				t.Errorf("a failed start changed the CA folder:\nbefore %s\nafter  %s", before, after)
			}
		})
	}
}

func TestFolderIsAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca")
	write(t, path, nil)
	_, err := Load(path, Options{})
	wantErr(t, err, "the CA folder is not a folder")
	_, err = LoadOrCreate(path, defaultNames, Options{})
	wantErr(t, err, "certs: CA folder: ")
	_, err = LoadOrCreate(filepath.Join(path, "ca"), defaultNames, Options{})
	wantErr(t, err, "certs: CA folder: ")
}

func TestErrorsHaveNoPath(t *testing.T) {
	_, dir, _ := newTestCA(t)
	remove(t, filepath.Join(dir, keyFileName))
	err := fileError(keyFileName, func() error { _, err := os.Lstat(filepath.Join(dir, keyFileName)); return err }())
	if bytes.Contains([]byte(err.Error()), []byte(dir)) || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("fileError = %q, want the file name only and ErrNotExist", err)
	}
	err = fileError(keyFileName, &os.LinkError{Op: "rename", Old: dir, New: dir, Err: os.ErrExist})
	if bytes.Contains([]byte(err.Error()), []byte(dir)) {
		t.Errorf("fileError = %q, want no path", err)
	}
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// snapshot lists the files of dir with their sizes and SHA-256 sums.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	for _, e := range entries {
		data, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		sum := sha256.Sum256(data)
		out = append(out, e.Name()+":"+hex.EncodeToString(sum[:4])+" "...)
	}
	return string(out)
}

func TestCreateNeverReplacesACA(t *testing.T) {
	running, dir, clock := newTestCA(t)
	before := snapshot(t, dir)
	// A start that saw the empty folder before the CA existed goes on to create one.
	wantErr(t, create(dir, nameSet{dns: []string{"localhost"}}, clock.now()), "ca.key exists already")
	if after := snapshot(t, dir); after != before {
		t.Errorf("create changed the CA folder:\nbefore %s\nafter  %s", before, after)
	}
	key := filepath.Join(dir, keyFileName)
	wantErr(t, writeNew(dir, keyFileName, []byte("x"), 0o600), "ca.key exists already")
	if got, err := os.ReadFile(key); err != nil || bytes.Equal(got, []byte("x")) {
		t.Errorf("the CA key of the running start %s was replaced", running)
	}
}

func TestConcurrentFirstStarts(t *testing.T) {
	for round := range 20 {
		dir := filepath.Join(t.TempDir(), "ca")
		fingerprints := make([]string, 8)
		errs := make([]error, len(fingerprints))
		var wg sync.WaitGroup
		for i := range fingerprints {
			wg.Go(func() {
				ca, err := LoadOrCreate(dir, defaultNames, Options{})
				errs[i] = err
				if err == nil {
					fingerprints[i] = ca.Fingerprint()
				}
			})
		}
		wg.Wait()
		disk, err := Load(dir, Options{})
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		for i, fp := range fingerprints {
			if errs[i] != nil || fp != disk.Fingerprint() {
				t.Fatalf("round %d: start %d got CA %q, error %v; the CA on disk is %q",
					round, i, fp, errs[i], disk.Fingerprint())
			}
		}
	}
}
