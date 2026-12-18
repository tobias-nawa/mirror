// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// testCert makes a self-signed certificate for 127.0.0.1 and a pool that trusts it.
func testCert(t *testing.T) (*tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mirror test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// tlsClient returns a client that trusts only the pool, with the given highest TLS version and dialer.
func tlsClient(t *testing.T, pool *x509.CertPool, maxVersion uint16, dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	t.Helper()
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool, MaxVersion: maxVersion},
		DialContext:       dial,
		ForceAttemptHTTP2: true,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func tlsConfig(cert *tls.Certificate) Config {
	cfg := plainConfig()
	cfg.TLS = TLSMirrorCA
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil }
	return cfg
}

func TestTLSHandshake(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, tlsConfig(cert), echoHandler(), nil)
	resp, err := tlsClient(t, pool, 0, nil).Get("https://" + addr(t, s) + "/livez")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatalf("got %d, TLS %+v", resp.StatusCode, resp.TLS)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("protocol %s, want HTTP/2 over TLS", resp.Proto)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok\n" {
		t.Fatalf("body %q", body)
	}
}

func TestTLSRefusesOldVersions(t *testing.T) {
	cert, pool := testCert(t)
	s := startServer(t, tlsConfig(cert), echoHandler(), nil)
	_, err := tlsClient(t, pool, tls.VersionTLS11, nil).Get("https://" + addr(t, s) + "/livez")
	if err == nil {
		t.Fatal("a TLS 1.1 client got an answer")
	}
}

func TestTLSRefusesPlainHTTP(t *testing.T) {
	cert, _ := testCert(t)
	s := startServer(t, tlsConfig(cert), echoHandler(), nil)
	code, _, _ := get(t, addr(t, s), request("GET", "/livez"))
	if code != http.StatusBadRequest {
		t.Fatalf("plain HTTP on a TLS port: %d", code)
	}
}

func TestTLSCertificateMode(t *testing.T) {
	cert, pool := testCert(t)
	cfg := tlsConfig(cert)
	cfg.TLS = TLSCertificate
	s := startServer(t, cfg, echoHandler(), nil)
	resp, err := tlsClient(t, pool, 0, nil).Get("https://" + addr(t, s) + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(body), "127.0.0.1 yes") {
		t.Fatalf("body %q", body)
	}
}

// TestTLSWithProxyProtocol sends the PROXY header before the TLS handshake, as a TCP load balancer does.
func TestTLSWithProxyProtocol(t *testing.T) {
	cert, pool := testCert(t)
	cfg := tlsConfig(cert)
	cfg.ClientAddress = FromProxyProtocol
	cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	s := startServer(t, cfg, echoHandler(), nil)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		_, err = io.WriteString(c, "PROXY TCP4 203.0.113.7 127.0.0.1 40000 443\r\n")
		return c, err
	}
	for _, maxVersion := range []uint16{tls.VersionTLS12, 0} {
		resp, err := tlsClient(t, pool, maxVersion, dial).Get("https://" + addr(t, s) + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.HasPrefix(string(body), "203.0.113.7 yes") {
			t.Fatalf("TLS version max %x: body %q", maxVersion, body)
		}
	}
}

func TestTLSReloadToNewCertificate(t *testing.T) {
	first, firstPool := testCert(t)
	second, secondPool := testCert(t)
	cfg := tlsConfig(first)
	s := startServer(t, cfg, echoHandler(), nil)
	cfg.Port = s.Addrs()[0].Port()
	if _, err := tlsClient(t, firstPool, 0, nil).Get("https://" + addr(t, s) + "/livez"); err != nil {
		t.Fatal(err)
	}
	next := tlsConfig(second)
	next.Port = cfg.Port
	if err := s.Reload(next); err != nil {
		t.Fatal(err)
	}
	resp, err := tlsClient(t, secondPool, 0, nil).Get("https://" + addr(t, s) + "/livez")
	if err != nil {
		t.Fatalf("new certificate after reload: %v", err)
	}
	_ = resp.Body.Close()
	if _, err := tlsClient(t, firstPool, 0, nil).Get("https://" + addr(t, s) + "/livez"); err == nil {
		t.Fatal("the old certificate is still served to new connections")
	}
}
