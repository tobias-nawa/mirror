// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// forge signs a server certificate for dns and ips with the key of ca, the key of the intermediate, as a thief of the
// key would, bypassing every check of issue.
func forge(t *testing.T, ca *CA, dns []string, ips ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "forged"},
		NotBefore: ca.cert.NotBefore, NotAfter: ca.cert.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: dns,
	}
	for _, s := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(s))
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.issuer, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestStolenKeyCannotSignOtherNames(t *testing.T) {
	cases := []struct {
		name    string
		caNames []string
		dns     []string
		ips     []string
		verify  string // the name a client asks for
		ok      bool
	}{
		{"a name of the CA", defaultNames, []string{"localhost"}, nil, "localhost", true},
		{"IPv4 address of the CA", defaultNames, nil, []string{"127.0.0.1"}, "127.0.0.1", true},
		{"IPv6 address of the CA", defaultNames, nil, []string{"::1"}, "::1", true},
		{"a name below a name of the CA", []string{"mirror.example"}, []string{"node-a.mirror.example"}, nil,
			"node-a.mirror.example", true},
		{"another host name", defaultNames, []string{"bank.example"}, nil, "bank.example", false},
		{"a name that ends like a name of the CA", []string{"mirror.example"}, []string{"evilmirror.example"}, nil,
			"evilmirror.example", false},
		{"the parent of a name of the CA", []string{"mirror.example"}, []string{"example"}, nil, "example", false},
		{"another IPv4 address", defaultNames, nil, []string{"127.0.0.2"}, "127.0.0.2", false},
		{"another IPv6 address", defaultNames, nil, []string{"::2"}, "::2", false},
		{"an allowed and another name", defaultNames, []string{"localhost", "bank.example"}, nil, "localhost", false},
		{"an IP address from a CA without one", []string{"mirror.example"}, nil, []string{"192.0.2.1"}, "192.0.2.1",
			false},
		{"an IPv6 address from a CA without one", []string{"mirror.example"}, nil, []string{"2001:db8::1"},
			"2001:db8::1", false},
		{"a host name from a CA without one", []string{"192.0.2.10"}, []string{"bank.example"}, nil, "bank.example",
			false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ca, _, clock := newTestCAFor(t, c.caNames)
			leaf := forge(t, ca, c.dns, c.ips...)
			err := verify(ca, leaf, c.verify, clock.now())
			if c.ok && err != nil {
				t.Errorf("a client refused %s: %v", c.verify, err)
			}
			if !c.ok && err == nil {
				t.Errorf("a client accepted %s from a certificate for %v %v", c.verify, c.dns, c.ips)
			}
		})
	}
}

func TestConstraintsOfANewCA(t *testing.T) {
	cases := []struct {
		name         string
		names        []string
		permittedDNS []string
		permittedIPs []string
		excludedDNS  []string
		excludedIPs  []string
	}{
		{"default names", defaultNames, []string{"localhost"}, []string{"127.0.0.1/32", "::1/128"}, nil, nil},
		{"host names only", []string{"Mirror.Example", "m2.example"}, []string{"mirror.example", "m2.example"}, nil,
			nil, []string{"0.0.0.0/0", "::/0"}},
		{"IP addresses only", []string{"192.0.2.10", "::ffff:192.0.2.11", "2001:db8::1"}, nil,
			[]string{"192.0.2.10/32", "192.0.2.11/32", "2001:db8::1/128"}, []string{""}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ca, _, _ := newTestCAFor(t, c.names)
			cert := ca.cert
			for _, level := range []*x509.Certificate{ca.cert, ca.issuer} {
				if !slices.Equal(level.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
					t.Errorf("%s: purposes %v, want only serverAuth", level.Subject.CommonName, level.ExtKeyUsage)
				}
			}
			if !cert.PermittedDNSDomainsCritical {
				t.Error("the name constraints are not critical")
			}
			if !slices.Equal(cert.PermittedDNSDomains, c.permittedDNS) || !slices.Equal(cert.ExcludedDNSDomains, c.excludedDNS) {
				t.Errorf("host names: permitted %q, excluded %q", cert.PermittedDNSDomains, cert.ExcludedDNSDomains)
			}
			if got := ranges(cert.PermittedIPRanges); !slices.Equal(got, c.permittedIPs) {
				t.Errorf("permitted IP ranges %v, want %v", got, c.permittedIPs)
			}
			if got := ranges(cert.ExcludedIPRanges); !slices.Equal(got, c.excludedIPs) {
				t.Errorf("excluded IP ranges %v, want %v", got, c.excludedIPs)
			}
			if len(cert.PermittedEmailAddresses)+len(cert.PermittedURIDomains) != 0 {
				t.Error("constraints on other kinds of names")
			}
		})
	}
}

func ranges(in []*net.IPNet) []string {
	var out []string
	for _, r := range in {
		out = append(out, r.String())
	}
	return out
}

func TestServerRefusesNamesOutsideTheCA(t *testing.T) {
	ca, srv, clock := newTestServerUnder(t, []string{"mirror.example", "192.0.2.10"}, []string{"mirror.example"})
	before := current(t, srv)
	cases := []struct {
		names []string
		want  string
	}{
		{[]string{"mirror.example", "other.example"}, `"other.example" is outside the names this CA may sign for ` +
			"(mirror.example, 192.0.2.10/32)"},
		{[]string{"192.0.2.11"}, `"192.0.2.11" is outside`},
		{[]string{"::1"}, `"::1" is outside`},
		{[]string{"example"}, `"example" is outside`},
	}
	for _, c := range cases {
		wantErr(t, srv.SetNames(c.names), c.want)
		if current(t, srv) != before {
			t.Fatalf("SetNames(%v) changed the certificate", c.names)
		}
	}
	_, err := ca.NewServer([]string{"localhost"})
	wantErr(t, err, `"localhost" is outside`)
	if err := srv.SetNames([]string{"node-a.mirror.example", "192.0.2.10"}); err != nil {
		t.Fatalf("a name below a name of the CA: %v", err)
	}
	if err := verify(ca, current(t, srv), "node-a.mirror.example", clock.now()); err != nil {
		t.Error(err)
	}
}

func TestLoadOrCreateChecksNames(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	_, err := LoadOrCreate(dir, nil, Options{})
	wantErr(t, err, "no names")
	_, err = LoadOrCreate(dir, []string{"*.example"}, Options{})
	wantErr(t, err, "is a wildcard")
	if _, err := Load(dir, Options{}); err == nil {
		t.Error("a call with bad names created a CA")
	}
	// The names of a start only shape a new CA. An existing CA keeps its constraints, and the server certificate
	// tells about a name outside them.
	ca, dir, clock := newTestCA(t)
	again, err := LoadOrCreate(dir, []string{"mirror.example"}, Options{Now: clock.now})
	if err != nil || again.Fingerprint() != ca.Fingerprint() {
		t.Fatalf("LoadOrCreate with other names: %v", err)
	}
	_, err = again.NewServer([]string{"mirror.example"})
	wantErr(t, err, `"mirror.example" is outside`)
}

// writeChain replaces the CA in dir with one whose root and intermediate are built from the templates, with new keys.
func writeChain(t *testing.T, dir string, root, issuer *x509.Certificate) {
	t.Helper()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signCert(t, filepath.Join(dir, certFileName), root, nil, rootKey, rootKey)
	rootCert := readCert(t, filepath.Join(dir, certFileName))
	signCert(t, filepath.Join(dir, issuerFileName), issuer, rootCert, issuerKey, rootKey)
	writePEM(t, filepath.Join(dir, keyFileName), pemKey, pkcs8(t, issuerKey))
}

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := parseCert(data, filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// chainCase changes the templates of a root and an intermediate that are, unchanged, in the form create writes.
type chainCase struct {
	name         string
	root, issuer func(tmpl *x509.Certificate)
	want         string
}

func full(tmpl *x509.Certificate) {
	tmpl.PermittedDNSDomainsCritical = true
	tmpl.PermittedDNSDomains = []string{"localhost"}
	tmpl.PermittedIPRanges = []*net.IPNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.CIDRMask(32, 32)}}
}

// runChainCases writes the chain of each case to a CA folder and checks what Load says.
func runChainCases(t *testing.T, cases []chainCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, dir, _ := newTestCA(t)
			ca := func(name string, pathLen int) *x509.Certificate {
				return &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
					KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
					MaxPathLen: pathLen, MaxPathLenZero: pathLen == 0}
			}
			root, issuer := ca("root", 1), ca("issuer", 0)
			full(root)
			full(issuer)
			c.root(root)
			c.issuer(issuer)
			writeChain(t, dir, root, issuer)
			_, err := Load(dir, Options{Now: newClock().now})
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			wantErr(t, err, c.want)
		})
	}
}

func TestLoadRefusesCAWithoutConstraints(t *testing.T) {
	same := func(*x509.Certificate) {}
	none := func(tmpl *x509.Certificate) {
		tmpl.PermittedDNSDomainsCritical, tmpl.PermittedDNSDomains, tmpl.PermittedIPRanges = false, nil, nil
	}
	runChainCases(t, []chainCase{
		{"the form create writes", same, same, ""},
		{"root without constraints", none, same, "ca.crt: the certificate does not limit"},
		{"intermediate without constraints", same, none, "ca-issuer.crt: the certificate does not limit"},
		{"not critical", same, func(tmpl *x509.Certificate) { tmpl.PermittedDNSDomainsCritical = false },
			"ca-issuer.crt: the certificate does not limit"},
		{"host names only", func(tmpl *x509.Certificate) { tmpl.PermittedIPRanges = nil }, same, "does not limit"},
		{"IP addresses only", same, func(tmpl *x509.Certificate) { tmpl.PermittedDNSDomains = nil }, "does not limit"},
		{"IPv4 excluded, IPv6 open", func(tmpl *x509.Certificate) {
			tmpl.PermittedIPRanges, tmpl.ExcludedIPRanges = nil, everyIP[:1]
		}, same, "does not limit"},
		{"every name excluded", same, func(tmpl *x509.Certificate) {
			tmpl.PermittedIPRanges, tmpl.ExcludedIPRanges = nil, everyIP
			tmpl.PermittedDNSDomains, tmpl.ExcludedDNSDomains = nil, []string{""}
		}, "ca-issuer.crt: the certificate does not limit"},
		{"every host name permitted", func(tmpl *x509.Certificate) { tmpl.PermittedDNSDomains = []string{""} }, same,
			"ca.crt: the certificate permits every host name"},
		{"an IP range", same, func(tmpl *x509.Certificate) { tmpl.PermittedIPRanges[0].Mask = net.CIDRMask(8, 32) },
			"ca-issuer.crt: the certificate permits the IP range 127.0.0.0/8, more than one address"},
		{"an email address", same, func(tmpl *x509.Certificate) {
			tmpl.PermittedEmailAddresses = []string{"example.com"}
		}, "does not limit"},
		{"a name that is not valid", same, func(tmpl *x509.Certificate) {
			tmpl.PermittedDNSDomains = []string{"*.localhost"}
		}, "does not limit"},
		{"another name in the intermediate", same, func(tmpl *x509.Certificate) {
			tmpl.PermittedDNSDomains = []string{"mirror.localhost"}
		}, "ca.crt and ca-issuer.crt limit different names"},
	})
}

func TestLoadRefusesOtherFormsOfCA(t *testing.T) {
	same := func(*x509.Certificate) {}
	pathLen := func(n int) func(*x509.Certificate) {
		return func(tmpl *x509.Certificate) { tmpl.MaxPathLen, tmpl.MaxPathLenZero = n, n == 0 }
	}
	runChainCases(t, []chainCase{
		{"root with path length 0", pathLen(0), same, "ca.crt: not a root certificate"},
		{"root with path length 2", pathLen(2), same, "ca.crt: not a root certificate"},
		{"root without path length", pathLen(-1), same, "ca.crt: not a root certificate"},
		{"intermediate with path length 1", same, pathLen(1), "ca-issuer.crt: not an intermediate certificate"},
		{"intermediate without path length", same, pathLen(-1), "ca-issuer.crt: not an intermediate certificate"},
		{"intermediate with the name of the root", same, func(tmpl *x509.Certificate) {
			tmpl.Subject = pkix.Name{CommonName: "root"}
		}, "ca-issuer.crt: not an intermediate certificate"},
		{"root without a purpose", func(tmpl *x509.Certificate) { tmpl.ExtKeyUsage = nil }, same,
			"ca.crt: the certificate may sign for other purposes than TLS servers"},
		{"intermediate for client authentication too", same, func(tmpl *x509.Certificate) {
			tmpl.ExtKeyUsage = append(tmpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
		}, "ca-issuer.crt: the certificate may sign for other purposes"},
		{"intermediate for any purpose", same, func(tmpl *x509.Certificate) {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
		}, "ca-issuer.crt: the certificate may sign for other purposes"},
		{"intermediate with an unknown purpose", same, func(tmpl *x509.Certificate) {
			tmpl.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3}}
		}, "ca-issuer.crt: the certificate may sign for other purposes"},
	})
}

func TestConstraintListOfACAThatSignsNoName(t *testing.T) {
	ca, _, _ := newTestCA(t)
	cert := *ca.issuer
	cert.PermittedDNSDomains, cert.PermittedIPRanges = nil, nil
	if got := (&CA{issuer: &cert}).constraintList(); got != "no name" {
		t.Errorf("constraintList() = %q", got)
	}
}

func TestIssueVerifiesTheNewCertificate(t *testing.T) {
	// An intermediate that allows only client certificates signs server certificates that no client accepts;
	// issue must stop them, whatever the check of the names said.
	ca, _, clock := newTestCA(t)
	issuer := *ca.issuer
	issuer.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	broken := &CA{key: ca.key, cert: ca.cert, issuer: &issuer, now: clock.now}
	set, err := parseNames(defaultNames)
	if err != nil {
		t.Fatal(err)
	}
	_, err = broken.issue(set)
	wantErr(t, err, "does not verify against the CA")
}

func TestServerRefusesKindsOfNamesTheCAExcludes(t *testing.T) {
	cases := []struct {
		caNames []string
		name    string
	}{
		{[]string{"192.0.2.10"}, "mirror.example"},
		{[]string{"mirror.example"}, "192.0.2.10"},
		{[]string{"mirror.example"}, "2001:db8::1"},
	}
	for _, c := range cases {
		ca, _, _ := newTestCAFor(t, c.caNames)
		_, err := ca.NewServer([]string{c.name})
		wantErr(t, err, `"`+c.name+`" is outside`)
	}
}

// TestSubjectOfTheServerCertificate checks that a server certificate without a host name has an empty subject and
// critical subject alternative names: GnuTLS and Java check a common name against the host name constraints, and
// the CA of an IP-only mirror permits no host name.
func TestSubjectOfTheServerCertificate(t *testing.T) {
	sanOID := asn1.ObjectIdentifier{2, 5, 29, 17}
	for _, c := range []struct {
		names    []string
		cn       string
		critical bool
	}{
		{[]string{"127.0.0.1", "::1"}, "", true},
		{defaultNames, "mirror", false},
	} {
		ca, srv, clock := newTestServer(t, c.names)
		leaf := current(t, srv)
		if leaf.Subject.CommonName != c.cn || len(leaf.Subject.Names) > 1 {
			t.Errorf("%v: subject %q, want common name %q", c.names, leaf.Subject, c.cn)
		}
		for _, ext := range leaf.Extensions {
			if ext.Id.Equal(sanOID) && ext.Critical != c.critical {
				t.Errorf("%v: subject alternative names critical = %v", c.names, ext.Critical)
			}
		}
		if err := verify(ca, leaf, "127.0.0.1", clock.now()); err != nil {
			t.Errorf("%v: %v", c.names, err)
		}
	}
}
