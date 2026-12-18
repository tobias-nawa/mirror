// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// resolver looks up the addresses of a host name. *net.Resolver implements it.
type resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// dialer resolves a host once, checks every address it got, and connects only to a checked address. It never
// hands a host name to the system dialer, so a second DNS answer cannot replace the checked one.
type dialer struct {
	resolver resolver
	classify func(netip.Addr) (addrClass, string)
	// timeout bounds the lookup and the TCP connect together.
	timeout time.Duration
}

// dial connects to host on port. Every address of the DNS answer must pass the check for r, not only the one used:
// an answer that mixes a public and an internal address is an attempt to reach the internal one.
func (d *dialer) dial(ctx context.Context, host string, port uint16, r reach) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	addrs, err := d.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if err := d.check(host, a, r); err != nil {
			return nil, err
		}
	}
	nd := net.Dialer{Control: d.control(host, r)}
	var errs []error
	for _, a := range addrs {
		conn, err := nd.DialContext(ctx, "tcp", netip.AddrPortFrom(a, port).String())
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
	}
	return nil, fmt.Errorf("connect to %s: %w", host, errors.Join(errs...))
}

func (d *dialer) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	addrs, err := d.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("look up %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("look up %s: no address", host)
	}
	out := make([]netip.Addr, len(addrs))
	for i, a := range addrs {
		out[i] = a.Unmap()
	}
	return out, nil
}

func (d *dialer) check(host string, a netip.Addr, r reach) error {
	class, name := d.classify(a)
	if r.permits(class) {
		return nil
	}
	switch {
	case class == classPublic:
		return refused("%s has the public address %s, and plain HTTP is allowed to a private address only", host, a)
	case class == classPrivate:
		return refused("%s has the address %s in %s; name the host as a private host to reach it", host, a, name)
	}
	return refused("%s has the address %s in %s, which mirror never connects to", host, a, name)
}

// control checks the address again just before the socket connects. It is the second line behind the check in
// dial: whatever path leads to a connect, the address that is used passes the same check.
func (d *dialer) control(host string, r reach) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return refused("cannot read the address %q of a connection to %s", address, host)
		}
		return d.check(host, ap.Addr(), r)
	}
}

// handshake runs the TLS handshake on conn within timeout. On an error it closes conn.
func handshake(ctx context.Context, conn net.Conn, cfg *tls.Config, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("TLS handshake with %s: %w", cfg.ServerName, err)
	}
	return tc, nil
}
