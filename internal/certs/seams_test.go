// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"
)

var errBroken = errors.New("broken")

// failingReader is a source of random numbers that the system broke.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errBroken }

// limitedReader gives n random bytes, then fails.
type limitedReader struct{ n int }

func (r *limitedReader) Read(p []byte) (int, error) {
	if r.n <= 0 {
		return 0, errBroken
	}
	n := min(len(p), r.n)
	r.n -= n
	return defaultRandom.Read(p[:n])
}

// failAfter returns a function that reports whether call number n or later fails, counting from 1.
func failAfter(n int) func() bool {
	calls := 0
	return func() bool { calls++; return calls >= n }
}

// breakSeams replaces the seams of create.go for one test, each failing from its call number; 0 keeps a seam.
func breakSeams(t *testing.T, keys, certs, parses, marshal int, rnd bool) {
	t.Helper()
	gen, create, parse, mk := generateKey, createCertificate, parseCertificate, encodePKCS8
	t.Cleanup(func() {
		generateKey, createCertificate, parseCertificate, encodePKCS8, random = gen, create, parse, mk, defaultRandom
	})
	if keys > 0 {
		fail := failAfter(keys)
		generateKey = func() (*ecdsa.PrivateKey, error) {
			if fail() {
				return nil, errBroken
			}
			return gen()
		}
	}
	if certs > 0 {
		fail := failAfter(certs)
		createCertificate = func(r io.Reader, tmpl, parent *x509.Certificate, pub, priv any) ([]byte, error) {
			if fail() {
				return nil, errBroken
			}
			return create(r, tmpl, parent, pub, priv)
		}
	}
	if parses > 0 {
		fail := failAfter(parses)
		parseCertificate = func(der []byte) (*x509.Certificate, error) {
			if fail() {
				return nil, errBroken
			}
			return parse(der)
		}
	}
	if marshal > 0 {
		encodePKCS8 = func(any) ([]byte, error) { return nil, errBroken }
	}
	if rnd {
		random = failingReader{}
	}
}

func TestCreateWhenTheSystemFails(t *testing.T) {
	cases := []struct {
		name                         string
		keys, certs, parses, marshal int
		rnd                          bool
		want                         string
	}{
		{"root key", 1, 0, 0, 0, false, "create the root key"},
		{"intermediate key", 2, 0, 0, 0, false, "create the intermediate key"},
		{"random numbers", 0, 0, 0, 0, true, "create a serial number"},
		{"random numbers for the intermediate", 0, 0, 0, 0, false, "create a serial number"},
		{"root certificate", 0, 1, 0, 0, false, "create the CA certificate"},
		{"read the root", 0, 0, 1, 0, false, "read the new CA certificate"},
		{"intermediate certificate", 0, 2, 0, 0, false, "create the intermediate certificate"},
		{"encode the key", 0, 0, 0, 1, false, "encode the CA key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			breakSeams(t, c.keys, c.certs, c.parses, c.marshal, c.rnd)
			if c.name == "random numbers for the intermediate" {
				// The root takes one serial number, the intermediate the next.
				random = &limitedReader{n: 16}
			}
			dir := filepath.Join(t.TempDir(), "ca")
			_, err := LoadOrCreate(dir, defaultNames, Options{Now: newClock().now})
			wantErr(t, err, c.want)
			if !errors.Is(err, errBroken) {
				t.Errorf("the error does not wrap the cause: %v", err)
			}
			if _, err := Load(dir, Options{Now: newClock().now}); err == nil {
				t.Error("a failed create left a CA that loads")
			}
		})
	}
}

func TestIssueWhenTheSystemFails(t *testing.T) {
	cases := []struct {
		name                string
		keys, certs, parses int
		rnd                 bool
		want                string
	}{
		{"server key", 1, 0, 0, false, "create the server key"},
		{"random numbers", 0, 0, 0, true, "create a serial number"},
		{"signature", 0, 1, 0, false, "sign the server certificate"},
		{"read the certificate", 0, 0, 1, false, "read the new server certificate"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, srv, clock := newTestServer(t, defaultNames)
			breakSeams(t, c.keys, c.certs, c.parses, 0, c.rnd)
			wantErr(t, srv.SetNames(defaultNames), c.want)
			// A renewal that fails keeps no expired certificate and says why.
			clock.add(serverValidity)
			_, err := srv.GetCertificate(nil)
			wantErr(t, err, c.want)
		})
	}
}

func TestMarshalNil(t *testing.T) {
	for _, m := range []interface{ MarshalJSON() ([]byte, error) }{(*CA)(nil), (*Server)(nil)} {
		if b, err := m.MarshalJSON(); err != nil || string(b) != "null" {
			t.Errorf("%T: %s, %v", m, b, err)
		}
	}
}

func TestLockHeldTooLong(t *testing.T) {
	_, dir, clock := newTestCA(t)
	unlock, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	wait := lockWait
	lockWait = 50 * time.Millisecond
	t.Cleanup(func() { lockWait = wait })
	_, err = LoadOrCreate(dir, defaultNames, Options{Now: clock.now})
	wantErr(t, err, "another start of mirror has held the CA folder")
}

func TestCreateWritesFilesThatDoNotLoad(t *testing.T) {
	// A key that does not belong to the intermediate is written, and the load after the create refuses it.
	other, err := generateKey()
	if err != nil {
		t.Fatal(err)
	}
	mk := encodePKCS8
	encodePKCS8 = func(any) ([]byte, error) { return mk(other) }
	t.Cleanup(func() { encodePKCS8 = mk })
	_, err = LoadOrCreate(filepath.Join(t.TempDir(), "ca"), defaultNames, Options{Now: newClock().now})
	wantErr(t, err, "ca-issuer.crt and ca.key do not belong together")
}
