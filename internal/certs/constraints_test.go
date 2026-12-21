// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"path/filepath"
	"slices"
	"testing"
)

// forge signs a server certificate for dns and ips with the key of ca, as a thief of the key would, bypassing every
// check of issue.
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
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

func TestLoadRefusesCAWithoutConstraints(t *testing.T) {
	full := func(tmpl *x509.Certificate) {
		tmpl.PermittedDNSDomainsCritical = true
		tmpl.PermittedDNSDomains = []string{"localhost"}
		tmpl.PermittedIPRanges = []*net.IPNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.CIDRMask(32, 32)}}
	}
	cases := []struct {
		name   string
		change func(tmpl *x509.Certificate)
		want   string
	}{
		{"no constraints", func(*x509.Certificate) {}, "does not limit"},
		{"not critical", func(tmpl *x509.Certificate) { full(tmpl); tmpl.PermittedDNSDomainsCritical = false },
			"does not limit"},
		{"host names only", func(tmpl *x509.Certificate) { full(tmpl); tmpl.PermittedIPRanges = nil }, "does not limit"},
		{"IP addresses only", func(tmpl *x509.Certificate) { full(tmpl); tmpl.PermittedDNSDomains = nil },
			"does not limit"},
		{"IPv4 excluded, IPv6 open", func(tmpl *x509.Certificate) {
			full(tmpl)
			tmpl.PermittedIPRanges, tmpl.ExcludedIPRanges = nil, everyIP[:1]
		}, "does not limit"},
		{"both limited", full, ""},
		{"every IP and every host name excluded", func(tmpl *x509.Certificate) {
			full(tmpl)
			tmpl.PermittedIPRanges, tmpl.ExcludedIPRanges = nil, everyIP
			tmpl.PermittedDNSDomains, tmpl.ExcludedDNSDomains = nil, []string{""}
		}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ca, dir, clock := newTestCA(t)
			tmpl := &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
			c.change(tmpl)
			signCert(t, filepath.Join(dir, certFileName), tmpl, nil, ca.key, ca.key)
			_, err := Load(dir, Options{Now: clock.now})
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

func TestConstraintListOfACAThatSignsNoName(t *testing.T) {
	ca, _, _ := newTestCA(t)
	cert := *ca.cert
	cert.PermittedDNSDomains, cert.PermittedIPRanges = nil, nil
	if got := (&CA{cert: &cert}).constraintList(); got != "no name" {
		t.Errorf("constraintList() = %q", got)
	}
}

func TestIssueVerifiesTheNewCertificate(t *testing.T) {
	// A CA certificate that allows only client certificates signs server certificates that no client accepts;
	// issue must stop them, whatever the check of the names said.
	ca, _, clock := newTestCA(t)
	cert := *ca.cert
	cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	broken := &CA{key: ca.key, cert: &cert, now: clock.now}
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
