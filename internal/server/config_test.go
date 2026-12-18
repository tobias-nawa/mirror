// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"crypto/tls"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func noCert(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }

func TestNewRejectsConfig(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	cases := []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"no name", func(c *Config) { c.Name = "" }, "port (no name): the port has no name"},
		{"no address", func(c *Config) { c.Addresses = nil }, "no address to listen on"},
		{"empty address", func(c *Config) { c.Addresses = []netip.Addr{{}} }, "an address is empty"},
		{"mapped address", func(c *Config) { c.Addresses = []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")} },
			"write 127.0.0.1"},
		{"duplicate address", func(c *Config) { c.Addresses = []netip.Addr{loopback, loopback} }, "listed twice"},
		{"unknown tls mode", func(c *Config) { c.TLS = "files" }, `unknown tls mode "files"`},
		{"empty tls mode", func(c *Config) { c.TLS = "" }, "unknown tls mode"},
		{"mirror-ca without certificate", func(c *Config) { c.TLS = TLSMirrorCA }, "needs a certificate source"},
		{"certificate without certificate", func(c *Config) { c.TLS = TLSCertificate }, "needs a certificate source"},
		{"off with certificate", func(c *Config) { c.GetCertificate = noCert }, "takes no certificate"},
		{"proxy mode from peer", func(c *Config) { c.TLS = TLSProxy }, "needs the client address from the proxy"},
		{"proxies from peer", func(c *Config) { c.TrustedProxies = proxies }, "taken from the connection"},
		{"proxy protocol without proxies", func(c *Config) { c.ClientAddress = FromProxyProtocol },
			"no trusted proxy is set"},
		{"forwarded without proxies", func(c *Config) { c.ClientAddress = FromForwardedFor }, "no trusted proxy"},
		{"unknown source", func(c *Config) { c.ClientAddress = 9 }, "unknown client address source 9"},
		{"empty prefix", func(c *Config) {
			c.ClientAddress, c.TrustedProxies = FromForwardedFor, []netip.Prefix{{}}
		}, "prefix is empty"},
		{"mapped prefix", func(c *Config) {
			c.ClientAddress = FromForwardedFor
			c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("::ffff:192.0.2.0/120")}
		}, "write it as IPv4"},
		{"negative size", func(c *Config) { c.Limits.MaxBodyBytes = -1 }, "size limit is negative"},
		{"negative header size", func(c *Config) { c.Limits.MaxHeaderBytes = -1 }, "size limit is negative"},
		{"negative timeout", func(c *Config) { c.Limits.IdleTimeout = -time.Second }, "timeout is negative"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := plainConfig()
			tc.edit(&cfg)
			_, err := New(cfg, http.NotFoundHandler(), nil, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New: got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

func TestNewAcceptsConfig(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"plain", func(*Config) {}},
		{"mirror-ca", func(c *Config) { c.TLS, c.GetCertificate = TLSMirrorCA, noCert }},
		{"certificate with proxy protocol", func(c *Config) {
			c.TLS, c.GetCertificate, c.ClientAddress, c.TrustedProxies = TLSCertificate, noCert, FromProxyProtocol, proxies
		}},
		{"proxy mode", func(c *Config) { c.TLS, c.ClientAddress, c.TrustedProxies = TLSProxy, FromForwardedFor, proxies }},
		{"both families", func(c *Config) { c.Addresses = append(c.Addresses, netip.IPv6Loopback()) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := plainConfig()
			tc.edit(&cfg)
			if _, err := New(cfg, http.NotFoundHandler(), nil, nil); err != nil {
				t.Fatalf("New: %v", err)
			}
		})
	}
}

func TestNewRejectsNilHandler(t *testing.T) {
	if _, err := New(plainConfig(), nil, nil, nil); err == nil || !strings.Contains(err.Error(), "no handler") {
		t.Fatalf("New: got %v, want no handler", err)
	}
}

func TestLimitsDefaults(t *testing.T) {
	got := Limits{MaxBodyBytes: 7}.withDefaults()
	want := DefaultLimits()
	want.MaxBodyBytes = 7
	if got != want {
		t.Fatalf("withDefaults: got %+v, want %+v", got, want)
	}
	if (Limits{}).withDefaults() != DefaultLimits() {
		t.Fatal("zero limits do not take every default")
	}
}

func TestConfigIsCopied(t *testing.T) {
	cfg := plainConfig()
	s, err := New(cfg, http.NotFoundHandler(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Addresses[0] = netip.MustParseAddr("192.0.2.1")
	if s.cfg.Addresses[0] != loopback {
		t.Fatal("the server shares the address slice of the caller")
	}
}

func TestTrusted(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28"), netip.MustParsePrefix("2001:db8::/32")}
	cases := []struct {
		addr string
		want bool
	}{
		{"192.0.2.5", true},
		{"::ffff:192.0.2.5", true},
		{"192.0.2.16", false},
		{"2001:db8::1", true},
		{"fe80::1%eth0", false},
		{"127.0.0.1", false},
	}
	for _, tc := range cases {
		if got := trusted(prefixes, netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("trusted(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	if trusted(prefixes, netip.Addr{}) {
		t.Error("the zero address is trusted")
	}
}
