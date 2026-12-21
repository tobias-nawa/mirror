// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth/oidc"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

// TestOIDCTargetsDefaultPort checks that an endpoint with the port 443 written out and one without it are one
// origin: the client of internal/upstream refuses an origin named twice, which would end every login.
func TestOIDCTargetsDefaultPort(t *testing.T) {
	t.Parallel()
	const issuer = "https://idp.example.com"
	fake := fakeProvider{
		issuer + "/.well-known/openid-configuration": map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + ":443/token",
			"jwks_uri": issuer + "/keys", "response_types_supported": []string{"code"},
			"code_challenge_methods_supported":      []string{"S256"},
			"id_token_signing_alg_values_supported": []string{"ES256"},
		},
		issuer + "/keys": map[string]any{"keys": []any{ecKey(t)}},
	}
	var dials [][]upstream.Target
	dial := func(targets []upstream.Target) (oidc.HTTP, error) {
		dials = append(dials, targets)
		if _, err := dialUpstream(targets); err != nil {
			return nil, err
		}
		return fake, nil
	}
	s := OIDCSettings{Issuer: issuer, ClientID: "mirror", Scopes: []string{"openid"}, RoleClaim: "groups",
		RoleMap: testRoleMap}
	o, err := newOIDC(s, time.Now, dial)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := o.Start(context.Background(), userOrigin, userCallback); err != nil {
		t.Fatal(err)
	}
	if len(dials) != 2 || len(dials[1]) != 1 {
		t.Errorf("targets %+v, want one target for the endpoints", dials)
	}
}

// privateAddr returns a private IPv4 address of this machine. The client of internal/upstream refuses loopback
// even for the private host, so a test of the real client needs a server on such an address.
func privateAddr(t *testing.T) net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
			return n.IP.To4()
		}
	}
	t.Skip("this machine has no private IPv4 address")
	return nil
}

// testCA writes a CA certificate to a file and returns the file and a server certificate for ip signed by it.
func testCA(t *testing.T, ip net.IP) (string, tls.Certificate) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{ip}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return file, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: key}
}

// TestOIDCThroughUpstream discovers a provider on a private address through the real client of internal/upstream,
// with the CA from a file, and refuses a key set behind a redirect.
func TestOIDCThroughUpstream(t *testing.T) {
	t.Parallel()
	ip := privateAddr(t)
	caFile, cert := testCA(t, ip)
	ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		t.Skipf("cannot listen on the private address: %v", err)
	}
	jwk := ecKey(t)
	srv := httptest.NewUnstartedServer(nil)
	srv.Listener.Close()
	srv.Listener = ln
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	issuer := "https://" + ln.Addr().String()
	// The handler runs on the server's goroutines, which a request from the client does not order after the
	// test's write, so the path is atomic.
	var keysPath atomic.Pointer[string]
	keysPath.Store(new("/keys"))
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/auth",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + *keysPath.Load(),
				"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"},
				"id_token_signing_alg_values_supported": []string{"ES256"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
		case "/moved":
			http.Redirect(w, r, "/keys", http.StatusFound)
		}
	})
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	s := OIDCSettings{Issuer: issuer, ClientID: "mirror", Scopes: []string{"openid"}, RoleClaim: "groups",
		RoleMap: testRoleMap, PrivateHost: ip.String(), RootCAs: pool}
	start := func() error {
		o, err := NewOIDC(s, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		_, authURL, err := o.Start(context.Background(), userOrigin, userCallback)
		if err == nil && !strings.HasPrefix(authURL, issuer+"/auth?") {
			t.Errorf("address %q", authURL)
		}
		return err
	}
	if err := start(); err != nil {
		t.Fatalf("login through the upstream client: %v", err)
	}
	keysPath.Store(new("/moved"))
	if err = start(); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("error %v, want a refused redirect", err)
	}
}
