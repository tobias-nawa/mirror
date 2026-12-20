// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Limits of a DNS name in its text form (RFC 1035, section 2.3.4): 63 octets per label, 253 for the name without
// the trailing dot.
const (
	maxLabel = 63
	maxName  = 253
)

// nameSet is a checked list of the names of the server certificate.
type nameSet struct {
	all []string // normalized, in the order given
	dns []string
	ips []net.IP
}

// parseNames checks every name and fails on the first bad one, so a typo never silently drops a name that clients
// use.
func parseNames(in []string) (nameSet, error) {
	if len(in) == 0 {
		return nameSet{}, errors.New("certs: no names for the server certificate; give at least one host name or " +
			"IP address that clients use")
	}
	var set nameSet
	seen := make(map[string]bool, len(in))
	for _, raw := range in {
		name, ip, err := parseName(raw)
		if err != nil {
			return nameSet{}, err
		}
		if seen[name] {
			return nameSet{}, fmt.Errorf("certs: name %+q is listed twice; remove one", raw)
		}
		seen[name] = true
		set.all = append(set.all, name)
		if ip != nil {
			set.ips = append(set.ips, ip)
		} else {
			set.dns = append(set.dns, name)
		}
	}
	return set, nil
}

// parseName returns the normalized form of one name, and the address when it is an IP address.
func parseName(raw string) (string, net.IP, error) {
	if raw == "" {
		return "", nil, errors.New("certs: empty name for the server certificate; remove it or give a host name")
	}
	if strings.Contains(raw, "*") {
		return "", nil, fmt.Errorf("certs: name %+q is a wildcard; list each host name on its own", raw)
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		// A zone such as %eth0 names an interface of this host; a certificate cannot hold it.
		if addr.Zone() != "" {
			return "", nil, fmt.Errorf("certs: IP address %+q has a zone; give the address without it", raw)
		}
		// An IPv4 address mapped into IPv6 goes into the certificate as the IPv4 address (crypto/x509 writes the
		// 4-byte form), so it is compared in that form too.
		addr = addr.Unmap()
		// 0.0.0.0 and :: mean "every address" to a listener; no client connects to them.
		if addr.IsUnspecified() {
			return "", nil, fmt.Errorf("certs: IP address %+q is unspecified; give an address that clients use", raw)
		}
		return addr.String(), addr.AsSlice(), nil
	}
	if err := checkDNSName(raw); err != nil {
		return "", nil, fmt.Errorf("certs: name %+q is neither an IP address nor a valid host name: %w", raw, err)
	}
	// Host names match without regard to case (RFC 4343), so the lowercase form finds duplicates.
	return strings.ToLower(raw), nil, nil
}

// checkDNSName accepts letters, digits, and hyphens in labels of 1 to 63 characters (RFC 1123, section 2.1).
// An internationalized name must be given in its ASCII form (xn--...).
func checkDNSName(name string) error {
	if len(name) > maxName {
		return fmt.Errorf("longer than %d characters", maxName)
	}
	if strings.HasSuffix(name, ".") {
		return errors.New("ends with a dot; remove it")
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if err := checkLabel(label); err != nil {
			return err
		}
	}
	// A name whose last label is all digits is a mistyped IP address, not a host name (RFC 3696, section 2).
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return errors.New("the last label is all digits")
	}
	return nil
}

func checkLabel(label string) error {
	if label == "" || len(label) > maxLabel {
		return fmt.Errorf("each part between dots must have 1 to %d characters", maxLabel)
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return errors.New("a part between dots starts or ends with a hyphen")
	}
	for i := range len(label) {
		c := label[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return errors.New("only letters a to z, digits, hyphens, and dots are allowed")
		}
	}
	return nil
}
