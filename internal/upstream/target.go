// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Target is one origin (scheme, host, port) that a client may reach, with the permissions an admin gave it.
// A redirect may lead only to another target of the same client.
type Target struct {
	// Scheme is "https", or "http" together with PlainHTTP.
	Scheme string
	// Host is the exact host name or IP address, without a port. It is compared in lower case and never as a
	// suffix: "example.com" does not cover "www.example.com".
	Host string
	// Port is the TCP port; 0 means 443 for https and 80 for http.
	Port uint16
	// PrivateHost lets this host resolve to a private address (RFC 1918, RFC 4193, RFC 6598). Loopback, link
	// local, and the cloud metadata services stay refused. From mirrors.<name>.upstream_private_host and
	// oidc.private_host.
	PrivateHost bool
	// RootCAs, when set, replaces the system roots for this host: its certificate must lead to a root in this
	// pool. Needs PrivateHost. From mirrors.<name>.upstream_ca_file and oidc.ca_file.
	RootCAs *x509.CertPool
	// PlainHTTP allows the scheme http for this host, and then only to a private address. Needs PrivateHost.
	// From mirrors.<name>.upstream_plain_http.
	PlainHTTP bool
	// Credential is sent as the Authorization header on every request to this exact origin, and to no other.
	Credential Credential
}

// origin is the key of a target: a request reaches a target only when all three parts are equal.
type origin struct {
	scheme string
	host   string
	port   uint16
}

func (o origin) String() string {
	return o.scheme + "://" + net.JoinHostPort(o.host, strconv.Itoa(int(o.port)))
}

// target is a checked Target with its TLS settings.
type target struct {
	origin
	reach      reach
	tls        *tls.Config
	credential Credential
}

func defaultPort(scheme string) uint16 {
	if scheme == "http" {
		return 80
	}
	return 443
}

// newTarget checks t and builds its settings. The rules of decision 0029 hold here as well as in the config:
// a target that the config would refuse is refused again.
func newTarget(t Target) (*target, error) {
	host, err := canonicalHost(t.Host)
	if err != nil {
		return nil, err
	}
	if err := checkPermissions(t); err != nil {
		return nil, fmt.Errorf("target %s: %w", host, err)
	}
	o := origin{scheme: t.Scheme, host: host, port: t.Port}
	if o.port == 0 {
		o.port = defaultPort(t.Scheme)
	}
	tt := &target{origin: o, reach: reachPublic, credential: t.Credential}
	switch {
	case t.PlainHTTP:
		tt.reach = reachPrivateOnly
	case t.PrivateHost:
		tt.reach = reachPrivate
	}
	if t.Scheme == "https" {
		tt.tls = &tls.Config{
			ServerName: host,
			// TLS 1.2 is the oldest version without known protocol breaks (RFC 8996 deprecates 1.0 and 1.1).
			MinVersion: tls.VersionTLS12,
			// nil means the system roots.
			RootCAs: t.RootCAs,
			// The transport speaks HTTP/1.1 only; see newTransport.
			NextProtos: []string{"http/1.1"},
		}
	}
	return tt, nil
}

func checkPermissions(t Target) error {
	switch {
	case t.Scheme != "https" && t.Scheme != "http":
		return fmt.Errorf("scheme %q: only https and http are known", t.Scheme)
	case t.Scheme == "http" && !t.PlainHTTP:
		return errors.New("scheme http needs the plain HTTP permission")
	case t.PlainHTTP && t.Scheme != "http":
		return errors.New("the plain HTTP permission needs the scheme http")
	case t.PlainHTTP && !t.PrivateHost:
		return errors.New("plain HTTP is allowed only for a private host")
	case t.RootCAs != nil && !t.PrivateHost:
		return errors.New("a CA pool is allowed only for a private host")
	case t.PlainHTTP && !t.Credential.IsZero():
		// The concepts allow plain HTTP for a private host but say nothing on credentials over it. A credential
		// in clear text is readable by every host on the path, so this fails closed.
		return errors.New("a credential is never sent over plain HTTP")
	}
	return nil
}

// canonicalHost returns host in lower case, or an IP address in its canonical form. A host name may hold only
// letters, digits, hyphens, and dots between non-empty labels, so no user info, port, path, or trailing dot.
func canonicalHost(host string) (string, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return "", fmt.Errorf("target host %q: an address with a zone is not allowed", host)
		}
		return a.Unmap().String(), nil
	}
	h := strings.ToLower(host)
	if h == "" || len(h) > 253 {
		return "", fmt.Errorf("target host %q: must be 1 to 253 characters (RFC 1035)", host)
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || !validLabel(label) {
			return "", fmt.Errorf("target host %q: not a host name", host)
		}
	}
	return h, nil
}

func validLabel(label string) bool {
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return label[0] != '-' && label[len(label)-1] != '-'
}

// originOf returns the origin of u. A URL whose host is not a valid host name or address gets an error.
func originOf(u *url.URL) (origin, error) {
	host, err := canonicalHost(u.Hostname())
	if err != nil {
		return origin{}, err
	}
	scheme := strings.ToLower(u.Scheme)
	port := defaultPort(scheme)
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return origin{}, fmt.Errorf("port %q is not a TCP port", p)
		}
		port = uint16(n)
	}
	return origin{scheme: scheme, host: host, port: port}, nil
}

// originOfAddr returns the origin of a "host:port" address that the transport dials for scheme.
func originOfAddr(scheme, addr string) (origin, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return origin{}, err
	}
	return originOf(&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port)})
}
