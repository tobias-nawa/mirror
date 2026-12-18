// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// privateAddr is an RFC 1918 address, built from octets for the gate `private`.
var privateAddr = netip.AddrFrom4([4]byte{10, 0, 0, 1})

func TestDNSRebinding(t *testing.T) {
	srv := httptest.NewTLSServer(okHandler("hello"))
	defer srv.Close()
	// The first answer is "public" (loopback counts as public in this test), every later one is private.
	res := newResolver().add("registry.example.com", addrs("127.0.0.1"), []netip.Addr{privateAddr})
	tg := targetFor(t, srv, "registry.example.com")
	tg.PrivateHost = false
	tg.RootCAs = nil
	c := mustClient(t, testOptions(tg), hooks{classify: loopbackAs(classPublic), resolver: res})
	u := urlFor(srv, "registry.example.com", "/")
	_, _, err := get(c, u)
	// The test certificate is not in the system roots: the first request gets past the address check and fails
	// in the TLS handshake, which shows that it connected to the checked address.
	if err == nil || isRefused(err) {
		t.Fatalf("first request: want a TLS error, got %v", err)
	}
	if n := res.count("registry.example.com"); n != 1 {
		t.Fatalf("first request: %d lookups, want 1: the dial must not resolve the name again", n)
	}
	_, _, err = get(c, u)
	if !isRefused(err) {
		t.Fatalf("second request: want a refusal of the private answer, got %v", err)
	}
}

func TestDNSRebindingWithReusedTarget(t *testing.T) {
	srv := httptest.NewTLSServer(okHandler("hello"))
	defer srv.Close()
	res := newResolver().add("registry.example.com", addrs("127.0.0.1"), addrs("169.254.169.254"))
	c := mustClient(t, testOptions(targetFor(t, srv, "registry.example.com")),
		hooks{classify: loopbackAs(classPrivate), resolver: res})
	u := urlFor(srv, "registry.example.com", "/")
	if _, body, err := get(c, u); err != nil || body != "hello" {
		t.Fatalf("first request: got %q %v", body, err)
	}
	c.CloseIdleConnections()
	if _, _, err := get(c, u); !isRefused(err) {
		t.Fatalf("second request: want a refusal of the metadata address, got %v", err)
	}
}

func TestMixedAnswerRefused(t *testing.T) {
	d := &dialer{classify: classify, timeout: time.Second,
		resolver: newResolver().add("mixed.example.com", addrs("1.1.1.1", "169.254.169.254"))}
	_, err := d.dial(context.Background(), "mixed.example.com", 443, reachPrivate)
	if !isRefused(err) {
		t.Fatalf("want a refusal, got %v", err)
	}
}

func TestDialErrors(t *testing.T) {
	res := newResolver().add("empty.example.com", nil)
	d := &dialer{classify: classify, timeout: time.Second, resolver: res}
	cases := []struct {
		name, host string
		reach      reach
		refused    bool
	}{
		{"unknown host", "missing.example.com", reachPublic, false},
		{"empty answer", "empty.example.com", reachPublic, false},
		{"loopback literal", "127.0.0.1", reachPrivate, true},
		{"mapped loopback literal", "::ffff:127.0.0.1", reachPrivate, true},
		{"private literal for a public target", privateAddr.String(), reachPublic, true},
		{"public literal over plain HTTP", "1.1.1.1", reachPrivateOnly, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := d.dial(context.Background(), tc.host, 443, tc.reach)
			if err == nil || isRefused(err) != tc.refused {
				t.Fatalf("got %v, want refused=%v", err, tc.refused)
			}
		})
	}
}

func TestConnectFailure(t *testing.T) {
	srv := httptest.NewServer(okHandler(""))
	addr := srv.Listener.Addr().String()
	srv.Close()
	ap := netip.MustParseAddrPort(addr)
	d := &dialer{classify: loopbackAs(classPrivate), timeout: time.Second, resolver: newResolver()}
	_, err := d.dial(context.Background(), "127.0.0.1", ap.Port(), reachPrivate)
	if err == nil || isRefused(err) {
		t.Fatalf("want a connect error, got %v", err)
	}
}

func TestDialTimeoutCoversLookup(t *testing.T) {
	res := newResolver()
	res.block = true
	d := &dialer{classify: classify, timeout: 50 * time.Millisecond, resolver: res}
	start := time.Now()
	_, err := d.dial(context.Background(), "slow.example.com", 443, reachPublic)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want a deadline error, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the lookup was not bounded by the dial timeout")
	}
}

func TestControlChecksAgain(t *testing.T) {
	d := &dialer{classify: classify, timeout: time.Second}
	cases := []struct {
		address string
		reach   reach
		ok      bool
	}{
		{"1.1.1.1:443", reachPublic, true},
		{"169.254.169.254:80", reachPrivate, false},
		{"[::1]:443", reachPrivate, false},
		{netip.AddrPortFrom(privateAddr, 443).String(), reachPublic, false},
		{netip.AddrPortFrom(privateAddr, 443).String(), reachPrivate, true},
		{"not an address", reachPublic, false},
	}
	for _, tc := range cases {
		err := d.control("h.example.com", tc.reach)("tcp", tc.address, nil)
		if (err == nil) != tc.ok {
			t.Errorf("%s: got %v, want ok=%v", tc.address, err, tc.ok)
		}
		if err != nil && !isRefused(err) {
			t.Errorf("%s: want a RefusedError, got %v", tc.address, err)
		}
	}
}
