// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

var (
	trustLoopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	trustOther    = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
)

func TestTrustedProxyRules(t *testing.T) {
	v2 := string(proxyV2(1, 0x11, inet4Block))
	cases := []struct {
		name    string
		tls     TLSMode
		source  ClientAddressSource
		proxies []netip.Prefix
		prefix  string // bytes before the request: a PROXY header
		headers []string
		path    string
		want    string // "closed", a status code, or the start of the body
	}{
		{"peer ignores the header", TLSOff, FromPeer, nil, "", []string{"X-Forwarded-For: 203.0.113.7"}, "/",
			"127.0.0.1 yes 0 "},
		{"forwarded from a trusted proxy", TLSProxy, FromForwardedFor, trustLoopback, "",
			[]string{"X-Forwarded-For: 198.51.100.1, 203.0.113.7"}, "/", "203.0.113.7 yes 0 "},
		{"forwarded on a plain port", TLSOff, FromForwardedFor, trustLoopback, "",
			[]string{"X-Forwarded-For: 203.0.113.7"}, "/", "203.0.113.7 yes"},
		{"forwarded header missing", TLSProxy, FromForwardedFor, trustLoopback, "", nil, "/", "400"},
		{"forwarded header garbage", TLSProxy, FromForwardedFor, trustLoopback, "",
			[]string{"X-Forwarded-For: 203.0.113.7, me"}, "/", "400"},
		{"health needs no forwarded header", TLSProxy, FromForwardedFor, trustLoopback, "", nil, "/readyz", "ok"},
		{"forwarded from an untrusted peer", TLSProxy, FromForwardedFor, trustOther, "",
			[]string{"X-Forwarded-For: 203.0.113.7"}, "/", "closed"},
		{"untrusted peer on a plain port", TLSOff, FromForwardedFor, trustOther, "", nil, "/livez", "closed"},
		{"proxy v1", TLSProxy, FromProxyProtocol, trustLoopback,
			"PROXY TCP4 203.0.113.7 127.0.0.1 40000 80\r\n", nil, "/", "203.0.113.7 yes"},
		{"proxy v2", TLSOff, FromProxyProtocol, trustLoopback, v2, nil, "/", "203.0.113.7 yes"},
		{"proxy unknown uses the peer", TLSProxy, FromProxyProtocol, trustLoopback, "PROXY UNKNOWN\r\n", nil, "/",
			"127.0.0.1 yes"},
		{"proxy local uses the peer", TLSProxy, FromProxyProtocol, trustLoopback, string(proxyV2(0, 0, nil)), nil,
			"/", "127.0.0.1 yes"},
		{"proxy header ignores forwarded", TLSProxy, FromProxyProtocol, trustLoopback,
			"PROXY TCP4 203.0.113.7 127.0.0.1 40000 80\r\n", []string{"X-Forwarded-For: 198.51.100.1"}, "/",
			"203.0.113.7 yes 0 "},
		{"proxy header missing", TLSProxy, FromProxyProtocol, trustLoopback, "", nil, "/", "closed"},
		{"proxy header broken", TLSProxy, FromProxyProtocol, trustLoopback, "PROXY TCP4 x y 1 2\r\n", nil, "/",
			"closed"},
		{"proxy header from an untrusted peer", TLSOff, FromProxyProtocol, trustOther,
			"PROXY TCP4 203.0.113.7 127.0.0.1 40000 80\r\n", nil, "/", "closed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := plainConfig()
			cfg.TLS, cfg.ClientAddress, cfg.TrustedProxies = tc.tls, tc.source, tc.proxies
			s := startServer(t, cfg, echoHandler(), nil)
			c := dial(t, addr(t, s))
			if _, err := io.WriteString(c, tc.prefix+request("GET", tc.path, tc.headers...)); err != nil {
				t.Fatal(err)
			}
			if tc.want == "closed" {
				expectClosed(t, c)
				return
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			got := string(body)
			if resp.StatusCode != http.StatusOK {
				got = resp.Status[:3]
			}
			if !strings.HasPrefix(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRefusalsAreLogged(t *testing.T) {
	cases := []struct {
		name    string
		source  ClientAddressSource
		proxies []netip.Prefix
		log     string
	}{
		{"untrusted peer", FromForwardedFor, trustOther, "the peer is not a trusted proxy"},
		{"bad header", FromProxyProtocol, trustLoopback, "PROXY protocol header refused"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs logBuffer
			cfg := plainConfig()
			cfg.TLS, cfg.ClientAddress, cfg.TrustedProxies = TLSProxy, tc.source, tc.proxies
			s, err := New(cfg, echoHandler(), nil, slog.New(slog.NewTextHandler(&logs, nil)))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
			c := dial(t, addr(t, s))
			_, _ = io.WriteString(c, request("GET", "/"))
			expectClosed(t, c)
			if !strings.Contains(logs.String(), tc.log) {
				t.Fatalf("log has no %q: %s", tc.log, logs.String())
			}
		})
	}
}
