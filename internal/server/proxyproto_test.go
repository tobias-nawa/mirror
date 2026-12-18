// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

// proxyV2 builds a version 2 header: command, family byte, address block, and TLVs.
func proxyV2(cmd, fam byte, addrs []byte, tlvs ...[]byte) []byte {
	payload := append([]byte(nil), addrs...)
	for _, t := range tlvs {
		payload = append(payload, t...)
	}
	out := append([]byte(nil), proxyV2Sig...)
	out = append(out, 0x20|cmd, fam)
	out = binary.BigEndian.AppendUint16(out, uint16(len(payload)))
	return append(out, payload...)
}

func tlv(typ byte, value []byte) []byte {
	out := []byte{typ}
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...)
}

// withCRC appends a CRC32C TLV with the correct checksum to a version 2 header.
func withCRC(h []byte) []byte {
	h = append(h, tlv(pp2TypeCRC32C, make([]byte, 4))...)
	binary.BigEndian.PutUint16(h[14:16], uint16(len(h)-proxyV2HeaderLen))
	sum := crc32.Checksum(h, crc32cTable)
	binary.BigEndian.PutUint32(h[len(h)-4:], sum)
	return h
}

var (
	inet4Block = []byte{203, 0, 113, 7, 192, 0, 2, 1, 0x30, 0x39, 0x01, 0xbb}
	inet6Block = func() []byte {
		src := netip.MustParseAddr("2001:db8::7").As16()
		dst := netip.MustParseAddr("2001:db8::1").As16()
		b := append(src[:], dst[:]...)
		return append(b, 0x30, 0x39, 0x01, 0xbb)
	}()
)

func TestReadProxyHeader(t *testing.T) {
	badCRC := withCRC(proxyV2(1, 0x11, inet4Block))
	badCRC[len(badCRC)-1] ^= 1
	cases := []struct {
		name  string
		in    []byte
		want  string // source address, "local", or "" for an error
		error string
	}{
		{"v1 tcp4", []byte("PROXY TCP4 203.0.113.7 192.0.2.1 12345 443\r\nGET"), "203.0.113.7:12345", ""},
		{"v1 tcp6", []byte("PROXY TCP6 2001:db8::7 2001:db8::1 1 443\r\n"), "[2001:db8::7]:1", ""},
		{"v1 tcp6 mapped", []byte("PROXY TCP6 ::ffff:203.0.113.7 ::1 1 2\r\n"), "203.0.113.7:1", ""},
		{"v1 port zero", []byte("PROXY TCP4 203.0.113.7 192.0.2.1 0 65535\r\n"), "203.0.113.7:0", ""},
		{"v1 unknown", []byte("PROXY UNKNOWN\r\n"), "local", ""},
		{"v1 unknown with addresses", []byte("PROXY UNKNOWN ffff::1 ffff::2 1 2\r\n"), "local", ""},
		{"v1 unknown glued", []byte("PROXY UNKNOWNX\r\n"), "", "5 fields"},
		{"v1 no crlf", []byte("PROXY TCP4 203.0.113.7 192.0.2.1 1 2\n"), "", "malformed"},
		{"v1 bare cr", []byte("PROXY TCP4 203.0.113.7\r192.0.2.1 1 2\r\n"), "", "malformed"},
		{"v1 too long", []byte("PROXY UNKNOWN " + strings.Repeat("a", 100) + "\r\n"), "", "first 107 bytes"},
		{"v1 short read", []byte("PROXY TCP4 203.0.113.7"), "", "EOF"},
		{"v1 wrong prefix", []byte("PROXX TCP4 203.0.113.7 192.0.2.1 1 2\r\n"), "", "malformed"},
		{"v1 four fields", []byte("PROXY TCP4 203.0.113.7 192.0.2.1 1\r\n"), "", "5 fields"},
		{"v1 double space", []byte("PROXY TCP4  203.0.113.7 192.0.2.1 1 2\r\n"), "", "5 fields"},
		{"v1 family mismatch", []byte("PROXY TCP4 2001:db8::7 192.0.2.1 1 2\r\n"), "", "address family"},
		{"v1 tcp6 with ipv4", []byte("PROXY TCP6 203.0.113.7 192.0.2.1 1 2\r\n"), "", "address family"},
		{"v1 udp", []byte("PROXY UDP4 203.0.113.7 192.0.2.1 1 2\r\n"), "", "unknown protocol"},
		{"v1 bad address", []byte("PROXY TCP4 203.0.113.700 192.0.2.1 1 2\r\n"), "", "invalid address"},
		{"v1 leading zero address", []byte("PROXY TCP4 203.0.113.07 192.0.2.1 1 2\r\n"), "", "invalid address"},
		{"v1 zone", []byte("PROXY TCP6 fe80::1%eth0 ::1 1 2\r\n"), "", "invalid address"},
		{"v1 leading zero port", []byte("PROXY TCP4 203.0.113.7 192.0.2.1 01 2\r\n"), "", "invalid port"},
		{"v1 port too big", []byte("PROXY TCP4 203.0.113.7 192.0.2.1 65536 2\r\n"), "", "invalid port"},
		{"v1 port sign", []byte("PROXY TCP4 203.0.113.7 192.0.2.1 +1 2\r\n"), "", "invalid port"},
		{"v1 empty port", []byte("PROXY TCP4 203.0.113.7 192.0.2.1 1 \r\n"), "", "invalid port"},
		{"v1 long port", []byte("PROXY TCP4 203.0.113.7 192.0.2.1 123456 2\r\n"), "", "invalid port"},
		{"v2 inet", proxyV2(1, 0x11, inet4Block), "203.0.113.7:12345", ""},
		{"v2 inet6", proxyV2(1, 0x21, inet6Block), "[2001:db8::7]:12345", ""},
		{"v2 tlv", proxyV2(1, 0x11, inet4Block, tlv(0xea, []byte("vpce-1"))), "203.0.113.7:12345", ""},
		{"v2 crc", withCRC(proxyV2(1, 0x11, inet4Block)), "203.0.113.7:12345", ""},
		{"v2 crc wrong", badCRC, "", "CRC32C check"},
		{"v2 crc size", proxyV2(1, 0x11, inet4Block, tlv(pp2TypeCRC32C, []byte{1, 2})), "", "wrong size"},
		{"v2 local", proxyV2(0, 0x00, nil), "local", ""},
		{"v2 local with block", proxyV2(0, 0x11, inet4Block), "local", ""},
		{"v2 proxy unspec", proxyV2(1, 0x00, nil), "", "only TCP"},
		{"v2 udp", proxyV2(1, 0x12, inet4Block), "", "only TCP"},
		{"v2 unix", proxyV2(1, 0x31, make([]byte, 216)), "", "only TCP"},
		{"v2 unknown command", proxyV2(2, 0x11, inet4Block), "", "unknown command"},
		{"v2 short block", proxyV2(1, 0x21, inet4Block), "", "shorter than its address block"},
		{"v2 tlv cut", proxyV2(1, 0x11, inet4Block, []byte{1, 0}), "", "ends inside a TLV"},
		{"v2 tlv long", proxyV2(1, 0x11, inet4Block, []byte{1, 0, 9, 1}), "", "longer than the header"},
		{"v2 version 1", append(append([]byte(nil), proxyV2Sig...), 0x11, 0x11, 0, 0), "", "wrong version"},
		{"v2 bad signature", append([]byte("\r\n\r\n\x00\r\nQUIX\n"), 0x21, 0x11, 0, 0), "", "wrong signature"},
		{"v2 short", proxyV2Sig[:8], "", "EOF"},
		{"v2 payload cut", proxyV2(1, 0x11, inet4Block)[:20], "", "EOF"},
		{"v2 over limit", append(append([]byte(nil), proxyV2Sig...), 0x21, 0x11, 0x08, 0x01), "", "the limit is 2048"},
		{"none", []byte("GET / HTTP/1.1\r\n\r\n"), "", "no PROXY protocol header"},
		{"tls", []byte{0x16, 0x03, 0x01}, "", "no PROXY protocol header"},
		{"empty", nil, "", "EOF"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, err := readProxyHeader(bufio.NewReader(bytes.NewReader(tc.in)))
			if tc.error != "" {
				if err == nil || !strings.Contains(err.Error(), tc.error) {
					t.Fatalf("got %+v, %v; want an error with %q", h, err, tc.error)
				}
				return
			}
			if err != nil {
				t.Fatalf("readProxyHeader: %v", err)
			}
			got := h.source.String()
			if h.local {
				got = "local"
			}
			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestReadProxyHeaderLeavesTheRest(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("PROXY TCP4 203.0.113.7 192.0.2.1 1 2\r\nGET / HTTP/1.1\r\n"))
	if _, err := readProxyHeader(br); err != nil {
		t.Fatal(err)
	}
	rest, _ := br.ReadString('\n')
	if rest != "GET / HTTP/1.1\r\n" {
		t.Fatalf("the reader lost bytes after the header: %q", rest)
	}
}

// FuzzReadProxyHeader checks that the parser never panics, never reads past its limits, and returns a usable
// address for every header it accepts.
func FuzzReadProxyHeader(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("PROXY TCP4 203.0.113.7 192.0.2.1 12345 443\r\n"),
		[]byte("PROXY TCP6 2001:db8::7 2001:db8::1 1 443\r\n"),
		[]byte("PROXY UNKNOWN\r\n"),
		proxyV2(1, 0x11, inet4Block),
		proxyV2(1, 0x21, inet6Block, tlv(0xea, []byte("vpce-1"))),
		withCRC(proxyV2(1, 0x11, inet4Block)),
		proxyV2(0, 0x00, nil),
		[]byte("GET / HTTP/1.1\r\n\r\n"),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		br := bufio.NewReader(r)
		h, err := readProxyHeader(br)
		consumed := len(data) - r.Len() - br.Buffered()
		if consumed > proxyV2HeaderLen+proxyV2MaxPayload {
			t.Fatalf("consumed %d bytes", consumed)
		}
		if err != nil {
			return
		}
		if len(data) > 0 && data[0] == 'P' && consumed > proxyV1MaxLen {
			t.Fatalf("v1 header of %d bytes accepted", consumed)
		}
		if !h.local && (!h.source.Addr().IsValid() || h.source.Addr().Is4In6() || h.source.Addr().Zone() != "") {
			t.Fatalf("accepted header with source %v", h.source)
		}
	})
}

func TestLastForwardedFor(t *testing.T) {
	cases := []struct {
		name   string
		values []string
		want   string
	}{
		{"one", []string{"203.0.113.7"}, "203.0.113.7"},
		{"chain", []string{"198.51.100.1, 203.0.113.7"}, "203.0.113.7"},
		{"no space", []string{"198.51.100.1,203.0.113.7"}, "203.0.113.7"},
		{"two lines", []string{"198.51.100.1", "203.0.113.7"}, "203.0.113.7"},
		{"ipv6", []string{"2001:db8::7"}, "2001:db8::7"},
		{"mapped", []string{"::ffff:203.0.113.7"}, "203.0.113.7"},
		{"missing", nil, ""},
		{"empty", []string{""}, ""},
		{"trailing comma", []string{"203.0.113.7,"}, ""},
		{"with port", []string{"203.0.113.7:443"}, ""},
		{"bracketed", []string{"[2001:db8::7]"}, ""},
		{"zone", []string{"fe80::1%eth0"}, ""},
		{"name", []string{"unknown"}, ""},
		{"spoofed first, garbage last", []string{"203.0.113.7, x"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.values {
				h.Add("X-Forwarded-For", v)
			}
			got, err := lastForwardedFor(h)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("got %v, want an error", got)
				}
				return
			}
			if err != nil || got.String() != tc.want {
				t.Fatalf("got %v, %v; want %s", got, err, tc.want)
			}
		})
	}
}

// FuzzLastForwardedFor checks that an accepted entry is a plain IP address without a zone.
func FuzzLastForwardedFor(f *testing.F) {
	for _, seed := range []string{"203.0.113.7", "198.51.100.1, 2001:db8::7", "", ",", "fe80::1%eth0"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, v string) {
		got, err := lastForwardedFor(http.Header{"X-Forwarded-For": {v}})
		if err == nil && (!got.IsValid() || got.Zone() != "" || got.Is4In6()) {
			t.Fatalf("accepted %q as %v", v, got)
		}
	})
}
