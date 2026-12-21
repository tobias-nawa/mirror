// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// serverValidity is the life of a server certificate. Its key lives only in memory and a new certificate costs one
// signature, so a short life costs nothing and limits how long a leaked server key is useful.
const serverValidity = 30 * 24 * time.Hour

// Server issues the server certificate from the CA and renews it after two thirds of its life, so a client never
// gets a certificate with less than 10 days left. It is safe for concurrent use.
type Server struct {
	ca *CA
	// mu lets one goroutine at a time issue a certificate; readers of cur never wait for it.
	mu  sync.Mutex
	cur atomic.Pointer[issued]
}

// issued is one server certificate and the names it was issued for.
type issued struct {
	cert    *tls.Certificate
	names   nameSet
	renewAt time.Time
}

// NewServer checks names and issues the first server certificate for them. A name is a host name or an IP
// address; an empty list, an empty name, a wildcard, a duplicate, a name outside the name constraints of the CA,
// and anything else are errors.
func (c *CA) NewServer(names []string) (*Server, error) {
	s := &Server{ca: c}
	if err := s.SetNames(names); err != nil {
		return nil, err
	}
	return s, nil
}

// SetNames checks names and issues a new server certificate for them; new connections get it at once. On an error
// the current certificate and names stay in force.
func (s *Server) SetNames(names []string) error {
	set, err := parseNames(names)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next, err := s.ca.issue(set)
	if err != nil {
		return err
	}
	s.cur.Store(next)
	return nil
}

// Names returns the names of the current server certificate in normalized form.
func (s *Server) Names() []string { return slices.Clone(s.cur.Load().names.all) }

// NotAfter returns the end of validity of the current server certificate without renewing it, for the metrics:
// reading it must not change it.
func (s *Server) NotAfter() time.Time { return s.cur.Load().cert.Leaf.NotAfter }

// GetCertificate returns the current server certificate and renews it when it is due. It fits
// tls.Config.GetCertificate and does not depend on the client hello: every name is in the one certificate.
func (s *Server) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if cur := s.cur.Load(); !cur.due(s.ca.wallNow()) {
		return cur.cert, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Another goroutine may have renewed it while this one waited.
	cur := s.cur.Load()
	if !cur.due(s.ca.wallNow()) {
		return cur.cert, nil
	}
	next, err := s.ca.issue(cur.names)
	if err != nil {
		return nil, err
	}
	s.cur.Store(next)
	return next.cert, nil
}

// due reports whether the certificate must be renewed at now. The check of NotAfter guards against a renewal time
// that is wrong for any reason: an expired certificate is never served.
func (i *issued) due(now time.Time) bool {
	return !now.Before(i.renewAt) || !now.Before(i.cert.Leaf.NotAfter)
}

// wallNow returns the time without its monotonic clock reading. Certificates expire by the wall clock, while the
// monotonic clock stops during a suspend and ignores a step of the wall clock; with the reading on both sides, Before
// would compare by the monotonic clock and serve an expired certificate after a suspend.
func (c *CA) wallNow() time.Time { return c.now().Round(0) }

// issue signs a new server certificate with a new key, from the intermediate. It never outlives the CA, and the
// chain it serves holds the intermediate, which clients do not have.
func (c *CA) issue(names nameSet) (*issued, error) {
	now := c.wallNow()
	if !now.Before(c.NotAfter()) {
		return nil, fmt.Errorf("certs: cannot issue a server certificate: the CA expired on %s; "+
			"run \"mirror certs new-ca\" to create a new CA, and give every client the new ca.crt",
			c.NotAfter().UTC().Format(time.RFC3339))
	}
	if err := c.checkPermits(names); err != nil {
		return nil, err
	}
	key, err := newKey("server")
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	notBefore := maxTime(now.Add(-backdate), maxTime(c.cert.NotBefore, c.issuer.NotBefore))
	notAfter := minTime(now.Add(serverValidity), c.NotAfter())
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               leafSubject(names),
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		// An ECDSA key signs the handshake and encrypts nothing (RFC 5480, section 3).
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    names.dns,
		IPAddresses: names.ips,
	}
	der, err := createCertificate(rand.Reader, tmpl, c.issuer, &key.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("certs: sign the server certificate: %w", err)
	}
	leaf, err := parseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certs: read the new server certificate: %w", err)
	}
	// crypto/x509 checks the chain and the name constraints by its own rules, so a mistake in checkPermits stops
	// the certificate here and never reaches a client.
	if err := c.verify(leaf, now); err != nil {
		return nil, err
	}
	return &issued{
		cert:    &tls.Certificate{Certificate: [][]byte{der, c.issuer.Raw}, PrivateKey: key, Leaf: leaf},
		names:   names,
		renewAt: now.Add(notAfter.Sub(now) * 2 / 3),
	}, nil
}

func (c *CA) verify(leaf *x509.Certificate, now time.Time) error {
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(c.cert)
	intermediates.AddCert(c.issuer)
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("certs: the new server certificate does not verify against the CA: %w", err)
	}
	return nil
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// String returns the names of the server certificate and never its key.
func (s *Server) String() string {
	if s == nil {
		return "certs.Server(nil)"
	}
	return "certs.Server(" + strings.Join(s.Names(), ", ") + ", key redacted)"
}

// GoString is String, so %#v does not print a key.
func (s *Server) GoString() string { return s.String() }

// Format prints String for every verb, so no verb prints a key.
func (s *Server) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// MarshalJSON writes the names and never a key.
func (s *Server) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte("null"), nil
	}
	return json.Marshal(struct {
		Names []string `json:"names"`
	}{s.Names()})
}

// leafSubject returns the subject of a server certificate for names. Clients check the names in DNSNames and
// IPAddresses; a fixed short common name stays within the 64 characters that RFC 5280, appendix A.1, allows, where a
// long host name would not. Without a host name the subject is empty: GnuTLS and Java check a common name against the
// host name constraints when the certificate has no host name, and the CA of an IP-only mirror permits none. With an
// empty subject, crypto/x509 marks the subject alternative names critical, as RFC 5280, section 4.2.1.6, requires.
func leafSubject(names nameSet) pkix.Name {
	if len(names.dns) == 0 {
		return pkix.Name{}
	}
	return pkix.Name{CommonName: "mirror"}
}
