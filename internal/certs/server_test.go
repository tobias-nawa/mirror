// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var defaultNames = []string{"localhost", "127.0.0.1", "::1"}

// newTestServer creates a CA that may sign for names and a server certificate for them.
func newTestServer(t *testing.T, names []string) (*CA, *Server, *fakeClock) {
	t.Helper()
	return newTestServerUnder(t, names, names)
}

// newTestServerUnder creates a CA that may sign for caNames and a server certificate for names.
func newTestServerUnder(t *testing.T, caNames, names []string) (*CA, *Server, *fakeClock) {
	t.Helper()
	ca, _, clock := newTestCAFor(t, caNames)
	srv, err := ca.NewServer(names)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return ca, srv, clock
}

func current(t *testing.T, srv *Server) *x509.Certificate {
	t.Helper()
	cert, err := srv.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	return cert.Leaf
}

// verify checks leaf against a pool with only the CA, for one name, at the time of the clock.
func verify(ca *CA, leaf *x509.Certificate, name string, now time.Time) error {
	intermediates := x509.NewCertPool()
	intermediates.AddCert(ca.issuer)
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots: poolOf(ca), Intermediates: intermediates, DNSName: name, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

func poolOf(ca *CA) *x509.CertPool {
	p := x509.NewCertPool()
	p.AppendCertsFromPEM(ca.CertificatePEM())
	return p
}

func TestServerCertificate(t *testing.T) {
	ca, srv, clock := newTestServer(t, []string{"Mirror.Example", "localhost", "127.0.0.1", "::1", "::ffff:192.0.2.1"})
	leaf := current(t, srv)
	for _, name := range []string{"mirror.example", "MIRROR.example", "localhost", "127.0.0.1", "::1", "192.0.2.1"} {
		if err := verify(ca, leaf, name, clock.now()); err != nil {
			t.Errorf("verify %s: %v", name, err)
		}
	}
	for _, name := range []string{"other.example", "sub.mirror.example", "127.0.0.2"} {
		if err := verify(ca, leaf, name, clock.now()); err == nil {
			t.Errorf("verify %s: no error for a name that is not in the certificate", name)
		}
	}
	if want := []string{"mirror.example", "localhost", "127.0.0.1", "::1", "192.0.2.1"}; !slices.Equal(srv.Names(), want) {
		t.Errorf("Names() = %v, want %v", srv.Names(), want)
	}
	checks := []struct {
		name string
		ok   bool
	}{
		{"not a CA", !leaf.IsCA && leaf.BasicConstraintsValid},
		{"only signs", leaf.KeyUsage == x509.KeyUsageDigitalSignature},
		{"server only", slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})},
		{"valid for 30 days", leaf.NotAfter.Equal(start.Add(30 * 24 * time.Hour))},
		{"backdated one hour", leaf.NotBefore.Equal(start.Add(-time.Hour))},
		{"serial has at most 128 bits", leaf.SerialNumber.Sign() > 0 && leaf.SerialNumber.BitLen() <= 128},
		{"ECDSA", leaf.PublicKeyAlgorithm == x509.ECDSA},
	}
	for _, c := range checks {
		if !c.ok {
			t.Errorf("server certificate: %s: no", c.name)
		}
	}
}

func TestRenewal(t *testing.T) {
	ca, srv, clock := newTestServer(t, defaultNames)
	first := current(t, srv)
	clock.add(20*24*time.Hour - time.Second)
	if current(t, srv).SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatal("renewed before two thirds of the life")
	}
	clock.add(time.Second)
	// NotAfter reads the certificate that is due and does not renew it.
	if !srv.NotAfter().Equal(first.NotAfter) {
		t.Fatalf("NotAfter = %v, want %v", srv.NotAfter(), first.NotAfter)
	}
	second := current(t, srv)
	if !srv.NotAfter().Equal(second.NotAfter) {
		t.Errorf("NotAfter after the renewal = %v, want %v", srv.NotAfter(), second.NotAfter)
	}
	if second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("not renewed after two thirds of the life")
	}
	if !second.NotAfter.Equal(clock.now().Add(serverValidity)) || second.PublicKey.(*ecdsa.PublicKey).Equal(first.PublicKey) {
		t.Error("renewed certificate does not have a new key and a full life")
	}
	if err := verify(ca, second, "localhost", clock.now()); err != nil {
		t.Errorf("renewed certificate: %v", err)
	}
	if !slices.Equal(srv.Names(), defaultNames) {
		t.Errorf("renewal changed the names to %v", srv.Names())
	}
}

func TestRenewalEndsWithTheCA(t *testing.T) {
	ca, srv, clock := newTestServer(t, defaultNames)
	clock.add(ca.NotAfter().Sub(clock.now()) - 3*24*time.Hour)
	leaf := current(t, srv)
	if !leaf.NotAfter.Equal(ca.NotAfter()) {
		t.Errorf("server certificate ends %v, after the CA at %v", leaf.NotAfter, ca.NotAfter())
	}
	clock.add(3 * 24 * time.Hour)
	_, err := srv.GetCertificate(nil)
	wantErr(t, err, "the CA expired on")
	wantErr(t, srv.SetNames([]string{"localhost"}), "the CA expired on")
	if !slices.Equal(srv.Names(), defaultNames) {
		t.Error("a failed SetNames changed the names")
	}
}

func TestSetNames(t *testing.T) {
	ca, srv, clock := newTestServerUnder(t, append(slices.Clone(defaultNames), "mirror.example", "192.0.2.10"),
		defaultNames)
	old := current(t, srv)
	if err := srv.SetNames([]string{"mirror.example", "192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	leaf := current(t, srv)
	if err := verify(ca, leaf, "mirror.example", clock.now()); err != nil {
		t.Error(err)
	}
	if err := verify(ca, leaf, "localhost", clock.now()); err == nil {
		t.Error("the old name is still in the new certificate")
	}
	wantErr(t, srv.SetNames([]string{"ok.example", "*.example"}), "is a wildcard")
	if current(t, srv) != leaf || leaf == old {
		t.Error("a failed SetNames changed the certificate")
	}
}

func TestNewServerRefusesBadNames(t *testing.T) {
	ca, _, _ := newTestCA(t)
	srv, err := ca.NewServer(nil)
	wantErr(t, err, "no names for the server certificate")
	if srv != nil {
		t.Error("NewServer returned a server with an error")
	}
}

func TestConcurrentGetCertificate(t *testing.T) {
	ca, srv, clock := newTestServerUnder(t, append(slices.Clone(defaultNames), "example"), defaultNames)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for range 16 {
		wg.Go(func() {
			for range 200 {
				cert, err := srv.GetCertificate(nil)
				if err == nil && cert.Leaf == nil {
					err = fmt.Errorf("certificate without leaf")
				}
				if err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Go(func() {
		for i := range 20 {
			clock.add(7 * 24 * time.Hour)
			if err := srv.SetNames([]string{"localhost", fmt.Sprintf("n%d.example", i)}); err != nil {
				errs <- err
				return
			}
		}
	})
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if err := verify(ca, current(t, srv), "n19.example", clock.now()); err != nil {
		t.Error(err)
	}
}

// bufferedConn queues writes and sends them from a goroutine, as a socket buffer does. net.Pipe alone blocks a write
// until the peer reads it, and a client that refuses the certificate writes an alert while the server still writes
// its first flight: both would wait for ever.
type bufferedConn struct {
	net.Conn
	writes chan []byte
	done   chan struct{}
}

func newBufferedConn(c net.Conn) *bufferedConn {
	b := &bufferedConn{Conn: c, writes: make(chan []byte, 64), done: make(chan struct{})}
	go func() {
		defer close(b.done)
		var err error
		for p := range b.writes {
			if err == nil {
				_, err = c.Write(p)
			}
		}
	}()
	return b
}

func (b *bufferedConn) Write(p []byte) (int, error) {
	b.writes <- slices.Clone(p)
	return len(p), nil
}

func (b *bufferedConn) Close() error {
	close(b.writes)
	<-b.done
	return b.Conn.Close()
}

// handshake runs a TLS handshake over an in-memory connection between a server that uses srv and a client with cfg.
// It needs no listener and no port.
func handshake(srv *Server, cfg *tls.Config) error {
	serverConn, clientConn := net.Pipe()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		server := tls.Server(newBufferedConn(serverConn), &tls.Config{GetCertificate: srv.GetCertificate, MinVersion: tls.VersionTLS12})
		_ = server.Handshake()
		_ = server.Close()
	}()
	client := tls.Client(clientConn, cfg)
	err := client.Handshake()
	_ = clientConn.Close()
	<-serverDone
	return err
}

func TestTLSHandshake(t *testing.T) {
	ca, srv, clock := newTestServerUnder(t, append(slices.Clone(defaultNames), "mirror.example"), defaultNames)
	cases := []struct {
		name       string
		serverName string
		roots      *x509.CertPool
		want       string
	}{
		{"host name", "localhost", poolOf(ca), ""},
		{"IPv4 address", "127.0.0.1", poolOf(ca), ""},
		{"IPv6 address", "::1", poolOf(ca), ""},
		{"name not in the certificate", "other.example", poolOf(ca), "not other.example"},
		{"client without the CA", "localhost", x509.NewCertPool(), "unknown authority"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := &tls.Config{ServerName: c.serverName, RootCAs: c.roots, Time: clock.now, MinVersion: tls.VersionTLS12}
			err := handshake(srv, cfg)
			if c.want == "" && err != nil {
				t.Fatalf("handshake: %v", err)
			}
			if c.want != "" {
				wantErr(t, err, c.want)
			}
		})
	}
	if err := srv.SetNames([]string{"mirror.example"}); err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{ServerName: "mirror.example", RootCAs: poolOf(ca), Time: clock.now, MinVersion: tls.VersionTLS12}
	if err := handshake(srv, cfg); err != nil {
		t.Errorf("handshake after SetNames: %v", err)
	}
}

func TestRedaction(t *testing.T) {
	ca, srv, _ := newTestServer(t, defaultNames)
	cert, err := srv.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	secrets := []*big.Int{ca.key.D, cert.PrivateKey.(*ecdsa.PrivateKey).D}
	jsonCA, _ := json.Marshal(ca)
	jsonSrv, _ := json.Marshal(srv)
	var out []string
	for _, v := range []any{ca, srv} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			out = append(out, fmt.Sprintf(verb, v))
		}
	}
	out = append(out, string(jsonCA), string(jsonSrv), ca.String(), ca.GoString(), srv.String(), srv.GoString())
	for _, s := range out {
		for _, d := range secrets {
			if strings.Contains(s, d.String()) || strings.Contains(s, d.Text(16)) {
				t.Fatalf("output %q has a private key", s)
			}
		}
		if !strings.Contains(s, "redacted") && !strings.Contains(s, ca.Fingerprint()) && !strings.Contains(s, "localhost") {
			t.Errorf("output %q is not the redacted form", s)
		}
	}
	var nilCA *CA
	var nilSrv *Server
	if fmt.Sprint(nilCA) != "certs.CA(nil)" || fmt.Sprint(nilSrv) != "certs.Server(nil)" {
		t.Error("nil values do not print as nil")
	}
	if b, _ := json.Marshal(nilCA); string(b) != "null" {
		t.Errorf("nil CA in JSON = %s", b)
	}
	if b, _ := json.Marshal(nilSrv); string(b) != "null" {
		t.Errorf("nil Server in JSON = %s", b)
	}
}

// A clock built on time.Now carries a monotonic reading, as the real clock does. Renewal must compare wall times.
func TestRenewalWithMonotonicClock(t *testing.T) {
	base := time.Now()
	var offset time.Duration
	var mu sync.Mutex
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return base.Add(offset)
	}
	ca, err := LoadOrCreate(filepath.Join(t.TempDir(), "ca"), defaultNames, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ca.NewServer(defaultNames)
	if err != nil {
		t.Fatal(err)
	}
	if r := srv.cur.Load().renewAt; r != r.Round(0) {
		t.Errorf("renewAt %v has a monotonic reading", r)
	}
	first := current(t, srv)
	mu.Lock()
	offset = 21 * 24 * time.Hour
	mu.Unlock()
	if current(t, srv).SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Error("not renewed after two thirds of the life")
	}
}

func TestExpiredCertificateIsRenewed(t *testing.T) {
	_, srv, clock := newTestServer(t, defaultNames)
	first := current(t, srv)
	// A renewal time that is wrong for any reason must not keep an expired certificate in use.
	broken := *srv.cur.Load()
	broken.renewAt = first.NotAfter.Add(365 * 24 * time.Hour)
	srv.cur.Store(&broken)
	clock.add(first.NotAfter.Sub(clock.now()))
	if got := current(t, srv); got.SerialNumber.Cmp(first.SerialNumber) == 0 || !clock.now().Before(got.NotAfter) {
		t.Error("an expired certificate was served")
	}
}
