// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"crypto/x509"
	"fmt"
	"net"
	"slices"
	"strings"
)

// The CA certificate carries name constraints (RFC 5280, section 4.2.1.10) for the names it was created for, so a
// stolen CA key cannot sign a certificate for another name that clients of this mirror accept (decision 0073).

// everyIP is the whole IPv4 and the whole IPv6 address space. An empty list of IP addresses excludes both, as the
// CA/Browser Forum Baseline Requirements, section 7.1.2.5.2, ask of a CA that may sign no IP address: without an
// iPAddress subtree, RFC 5280 leaves IP addresses unconstrained.
var everyIP = []*net.IPNet{
	{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 8*net.IPv4len)},
	{IP: net.IPv6zero, Mask: net.CIDRMask(0, 8*net.IPv6len)},
}

// constrain adds to tmpl the name constraints for names: each host name, which RFC 5280 extends to the names
// below it, and each IP address alone. The extension is critical, as RFC 5280 requires, so a client that does not
// know it refuses the CA and never trusts it without the limit.
func constrain(tmpl *x509.Certificate, names nameSet) {
	tmpl.PermittedDNSDomainsCritical = true
	if len(names.dns) == 0 {
		// A zero-length dNSName excludes every host name (Baseline Requirements, section 7.1.2.5.2).
		tmpl.ExcludedDNSDomains = []string{""}
	}
	tmpl.PermittedDNSDomains = slices.Clone(names.dns)
	if len(names.ips) == 0 {
		tmpl.ExcludedIPRanges = everyIP
	}
	for _, ip := range names.ips {
		bits := 8 * len(ip)
		tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
}

// checkConstrained fails unless cert limits both host names and IP addresses in a critical extension. A CA without
// that limit signs for any name, so mirror does not use it.
func checkConstrained(cert *x509.Certificate, name string) error {
	dns := len(cert.PermittedDNSDomains) > 0 || slices.Contains(cert.ExcludedDNSDomains, "")
	ips := len(cert.PermittedIPRanges) > 0 || excludesEveryIP(cert.ExcludedIPRanges)
	if cert.PermittedDNSDomainsCritical && dns && ips {
		return nil
	}
	return fmt.Errorf("certs: %s: the certificate does not limit the host names and IP addresses it may sign for; "+
		"run \"mirror certs new-ca\" to create a CA for tls.names, and give every client the new ca.crt", name)
}

func excludesEveryIP(ranges []*net.IPNet) bool {
	var v4, v6 bool
	for _, r := range ranges {
		ones, _ := r.Mask.Size()
		v4 = v4 || ones == 0 && len(r.IP) == net.IPv4len
		v6 = v6 || ones == 0 && len(r.IP) == net.IPv6len
	}
	return v4 && v6
}

// checkPermits fails on the first name of names that the intermediate certificate may not sign for; the root
// carries the same constraints. A name outside cannot be
// added later: the constraints are part of the CA certificate that every client trusts.
func (c *CA) checkPermits(names nameSet) error {
	for _, name := range names.dns {
		if !c.permitsDNS(name) {
			return c.outside(name)
		}
	}
	for _, ip := range names.ips {
		if !c.permitsIP(ip) {
			return c.outside(ip.String())
		}
	}
	return nil
}

// permitsDNS applies the rules of RFC 5280, section 4.2.1.10, to a host name in lowercase: a constraint matches
// the name itself and every name below it, and a zero-length constraint matches every name.
func (c *CA) permitsDNS(name string) bool {
	match := func(constraint string) bool {
		constraint = strings.ToLower(constraint)
		return constraint == "" || name == constraint || strings.HasSuffix(name, "."+constraint)
	}
	if slices.ContainsFunc(c.issuer.ExcludedDNSDomains, match) {
		return false
	}
	return len(c.issuer.PermittedDNSDomains) == 0 || slices.ContainsFunc(c.issuer.PermittedDNSDomains, match)
}

func (c *CA) permitsIP(ip net.IP) bool {
	// A range matches only an address of its own length (RFC 5280, section 4.2.1.10): an IPv4 range never
	// matches an IPv6 address.
	match := func(r *net.IPNet) bool { return len(r.IP) == len(ip) && r.Contains(ip) }
	if slices.ContainsFunc(c.issuer.ExcludedIPRanges, match) {
		return false
	}
	return len(c.issuer.PermittedIPRanges) == 0 || slices.ContainsFunc(c.issuer.PermittedIPRanges, match)
}

func (c *CA) outside(name string) error {
	return fmt.Errorf("certs: name %+q is outside the names this CA may sign for (%s); the limit is part of "+
		"ca.crt and cannot change: run \"mirror certs new-ca\" to create a CA for tls.names, and give every client "+
		"the new ca.crt", name, c.constraintList())
}

// constraintList returns the names the CA may sign for, as a list for messages: each host name, which includes the
// names below it, and each IP range.
func (c *CA) constraintList() string {
	var out []string
	out = append(out, c.issuer.PermittedDNSDomains...)
	for _, r := range c.issuer.PermittedIPRanges {
		out = append(out, r.String())
	}
	if len(out) == 0 {
		return "no name"
	}
	return strings.Join(out, ", ")
}
