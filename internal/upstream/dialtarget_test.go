// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"testing"
)

// The transport dials only after a request passed the target check, so these addresses never reach the dial
// functions through Get. The check at dial time is the second line: a dial that names no target must not connect,
// whatever led the transport there.
func TestDialRefusesAddressWithoutTarget(t *testing.T) {
	tg := Target{Scheme: "https", Host: "registry.example.com", PrivateHost: true}
	res := newResolver().add("registry.example.com", addrs("127.0.0.1"))
	c := mustClient(t, testOptions(tg), hooks{classify: loopbackAs(classPrivate), resolver: res})
	cases := []struct {
		name string
		dial func(context.Context, string, string) error
		addr string
	}{
		{"plain, no port", dialErr(c.dialPlain), "registry.example.com"},
		{"plain, bad port", dialErr(c.dialPlain), "registry.example.com:http"},
		{"plain, other host", dialErr(c.dialPlain), "other.example.com:80"},
		{"plain, target over http", dialErr(c.dialPlain), "registry.example.com:443"},
		{"TLS, no port", dialErr(c.dialTLS), "registry.example.com"},
		{"TLS, other port", dialErr(c.dialTLS), "registry.example.com:8443"},
		{"TLS, other host", dialErr(c.dialTLS), "other.example.com:443"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.dial(context.Background(), "tcp", tc.addr)
			if !isRefused(err) {
				t.Fatalf("want a refusal, got %v", err)
			}
		})
	}
	if n := res.count("registry.example.com") + res.count("other.example.com"); n != 0 {
		t.Errorf("the refused dials looked up %d names", n)
	}
}

// A TLS dial to a target whose name does not resolve fails before a handshake starts.
func TestDialTLSFailsWhenTheNameDoesNotResolve(t *testing.T) {
	tg := Target{Scheme: "https", Host: "registry.example.com", PrivateHost: true}
	c := mustClient(t, testOptions(tg), hooks{classify: loopbackAs(classPrivate), resolver: newResolver()})
	conn, err := c.dialTLS(context.Background(), "tcp", "registry.example.com:443")
	if err == nil {
		_ = conn.Close()
		t.Fatal("the dial succeeded")
	}
}

func dialErr[C interface{ Close() error }](f func(context.Context, string, string) (C, error)) func(
	context.Context, string, string) error {
	return func(ctx context.Context, network, addr string) error {
		conn, err := f(ctx, network, addr)
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
}
