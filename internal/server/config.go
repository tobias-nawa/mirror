// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Default port numbers of decision 0038. The config package owns the keys; these are the values it falls back to.
const (
	PortRepository = 6477
	PortUser       = 5477
	PortAdmin      = 4477
	PortCluster    = 10477
	PortMetrics    = 20477
)

// TLSMode is the value of `<port>.tls` in the config reference.
type TLSMode string

// The TLS modes of a port.
const (
	// TLSMirrorCA ends TLS with a certificate that the CA of mirror issues. The caller passes GetCertificate.
	TLSMirrorCA TLSMode = "mirror-ca"
	// TLSCertificate ends TLS with a certificate and key of the operator. The caller loads the files and passes
	// GetCertificate.
	TLSCertificate TLSMode = "certificate"
	// TLSProxy serves plain HTTP to a reverse proxy that ends TLS. Only the trusted proxies may connect.
	TLSProxy TLSMode = "proxy"
	// TLSOff serves plain HTTP.
	TLSOff TLSMode = "off"
)

// ClientAddressSource says where the client address of a request comes from.
type ClientAddressSource int

// The sources of the client address.
const (
	// FromPeer takes the address of the TCP connection. It is the only source without trusted proxies.
	FromPeer ClientAddressSource = iota
	// FromProxyProtocol takes the source address of the PROXY protocol header that a trusted proxy sends first on
	// every connection.
	FromProxyProtocol
	// FromForwardedFor takes the last entry of the X-Forwarded-For header that a trusted proxy wrote.
	FromForwardedFor
)

// Config is the setting of one port. It is copied on New and Reload; the caller may reuse it.
type Config struct {
	// Name of the port, such as "repository". It appears in logs and errors.
	Name string
	// Addresses gets one listener each, on Port. Port 0 picks a free port per address, for tests.
	Addresses []netip.Addr
	Port      uint16
	TLS       TLSMode
	// GetCertificate returns the server certificate for TLSMirrorCA and TLSCertificate. It must be nil for the
	// other modes. It is called on every handshake, so a renewed certificate needs no reload.
	GetCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	// TrustedProxies are the only peers that may connect when ClientAddress is not FromPeer.
	TrustedProxies []netip.Prefix
	ClientAddress  ClientAddressSource
	// Health serves /livez and /readyz before the handler of the caller (repository port and user port).
	Health bool
	// Limits of the port. A zero field takes its default.
	Limits Limits
}

// Limits bound the size and the time of every request on a port. A zero field takes the value of DefaultLimits.
type Limits struct {
	MaxHeaderBytes    int
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxBodyBytes      int64
}

// DefaultLimits returns the limits that a port gets when the caller sets none.
func DefaultLimits() Limits {
	return Limits{
		// 64 KiB holds a bearer token and a full set of session cookies. The 1 MiB of net/http
		// (http.DefaultMaxHeaderBytes) lets one client hold a megabyte per connection before the handler runs.
		MaxHeaderBytes: 64 << 10,
		// A client that sends its request line and headers takes well under a second; 10 seconds also covers a
		// slow link and cuts off a client that trickles a header byte by byte to hold the connection.
		ReadHeaderTimeout: 10 * time.Second,
		// Requests to mirror carry small bodies (API calls and forms), bounded by MaxBodyBytes.
		ReadTimeout: 60 * time.Second,
		// A package file of 2 GB at 2 MB/s takes about 17 minutes. 30 minutes is the end for one response; a
		// handler that needs longer extends its own deadline with http.ResponseController.
		WriteTimeout: 30 * time.Minute,
		// Longer than the 60-second idle timeout of common load balancers, so the balancer closes an idle
		// connection first and never sends a request on one that mirror has just closed.
		IdleTimeout: 120 * time.Second,
		// mirror only serves packages and takes no upload; the largest request body is an API call or a form.
		MaxBodyBytes: 1 << 20,
	}
}

// withDefaults returns the limits with every zero field set to its default.
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxHeaderBytes == 0 {
		l.MaxHeaderBytes = d.MaxHeaderBytes
	}
	if l.ReadHeaderTimeout == 0 {
		l.ReadHeaderTimeout = d.ReadHeaderTimeout
	}
	if l.ReadTimeout == 0 {
		l.ReadTimeout = d.ReadTimeout
	}
	if l.WriteTimeout == 0 {
		l.WriteTimeout = d.WriteTimeout
	}
	if l.IdleTimeout == 0 {
		l.IdleTimeout = d.IdleTimeout
	}
	if l.MaxBodyBytes == 0 {
		l.MaxBodyBytes = d.MaxBodyBytes
	}
	return l
}

func (l Limits) validate() error {
	if l.MaxHeaderBytes < 0 || l.MaxBodyBytes < 0 {
		return errors.New("a size limit is negative")
	}
	if l.ReadHeaderTimeout < 0 || l.ReadTimeout < 0 || l.WriteTimeout < 0 || l.IdleTimeout < 0 {
		return errors.New("a timeout is negative")
	}
	return nil
}

// prepared checks the config and returns a copy with defaults set and no slice shared with the caller.
func (c Config) prepared() (Config, error) {
	if err := c.validate(); err != nil {
		name := c.Name
		if name == "" {
			name = "(no name)"
		}
		return Config{}, fmt.Errorf("port %s: %w", name, err)
	}
	c.Addresses = append([]netip.Addr(nil), c.Addresses...)
	c.TrustedProxies = append([]netip.Prefix(nil), c.TrustedProxies...)
	c.Limits = c.Limits.withDefaults()
	return c, nil
}

func (c Config) validate() error {
	if c.Name == "" {
		return errors.New("the port has no name")
	}
	if err := validateAddresses(c.Addresses); err != nil {
		return err
	}
	if err := c.validateTLS(); err != nil {
		return err
	}
	if err := c.validateProxies(); err != nil {
		return err
	}
	return c.Limits.validate()
}

func validateAddresses(addrs []netip.Addr) error {
	if len(addrs) == 0 {
		return errors.New("no address to listen on; give at least one, such as 127.0.0.1")
	}
	seen := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		switch {
		case !a.IsValid():
			return errors.New("an address is empty")
		case a.Is4In6():
			return fmt.Errorf("address %s is an IPv4 address in IPv6 form; write %s", a, a.Unmap().WithZone(""))
		case seen[a]:
			return fmt.Errorf("address %s is listed twice", a)
		}
		seen[a] = true
	}
	return nil
}

func (c Config) validateTLS() error {
	switch c.TLS {
	case TLSMirrorCA, TLSCertificate:
		if c.GetCertificate == nil {
			return fmt.Errorf("tls mode %q needs a certificate source", c.TLS)
		}
	case TLSProxy, TLSOff:
		if c.GetCertificate != nil {
			return fmt.Errorf("tls mode %q serves plain HTTP and takes no certificate", c.TLS)
		}
	default:
		return fmt.Errorf("unknown tls mode %q; use mirror-ca, certificate, proxy, or off", c.TLS)
	}
	return nil
}

func (c Config) validateProxies() error {
	switch c.ClientAddress {
	case FromPeer:
		if len(c.TrustedProxies) > 0 {
			return errors.New("trusted proxies are set, but the client address is taken from the connection")
		}
		if c.TLS == TLSProxy {
			return errors.New("tls mode \"proxy\" needs the client address from the proxy")
		}
		return nil
	case FromProxyProtocol, FromForwardedFor:
	default:
		return fmt.Errorf("unknown client address source %d", c.ClientAddress)
	}
	if len(c.TrustedProxies) == 0 {
		return errors.New("the client address comes from a proxy, but no trusted proxy is set")
	}
	for _, p := range c.TrustedProxies {
		if !p.IsValid() {
			return errors.New("a trusted proxy prefix is empty")
		}
		if p.Addr().Is4In6() {
			return fmt.Errorf("trusted proxy %s is an IPv4 prefix in IPv6 form; write it as IPv4", p)
		}
	}
	return nil
}

// trusted reports whether a peer address is in one of the prefixes.
func trusted(prefixes []netip.Prefix, peer netip.Addr) bool {
	peer = peer.Unmap().WithZone("")
	for _, p := range prefixes {
		if p.Contains(peer) {
			return true
		}
	}
	return false
}
