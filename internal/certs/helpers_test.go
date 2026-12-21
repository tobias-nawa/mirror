// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// start is a fixed time, so tests do not depend on the real clock.
var start = time.Date(2030, time.March, 1, 12, 0, 0, 0, time.UTC)

// fakeClock is a clock that tests move. It is safe for concurrent use.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: start} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// newTestCA creates a CA for defaultNames in a new folder and returns the CA, the folder, and the clock.
func newTestCA(t *testing.T) (*CA, string, *fakeClock) {
	t.Helper()
	return newTestCAFor(t, defaultNames)
}

// newTestCAFor creates a CA that may sign for names.
func newTestCAFor(t *testing.T, names []string) (*CA, string, *fakeClock) {
	t.Helper()
	clock := newClock()
	dir := filepath.Join(t.TempDir(), "ca")
	ca, err := LoadOrCreate(dir, names, Options{Now: clock.now})
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	return ca, dir, clock
}

// wantErr fails the test unless err is set and its message has want.
func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("got no error, want one with %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("got error %q, want one with %q", err, want)
	}
}

// issuerPEMOf returns the intermediate certificate of ca in PEM, as in ca-issuer.crt.
func issuerPEMOf(ca *CA) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: pemCert, Bytes: ca.issuer.Raw})
}

// pool returns a certificate pool with only the CA certificate.
func pool(t *testing.T, ca *CA) *x509.CertPool {
	t.Helper()
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(ca.CertificatePEM()) {
		t.Fatal("cannot add the CA certificate to a pool")
	}
	return p
}
