// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/netip"
	"strings"
)

// The PROXY protocol, versions 1 and 2: https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt
// Section numbers in this file refer to that text.
const (
	// Section 2.1: "If the CRLF sequence is not found in the first 107 characters, the receiver should declare the
	// line invalid."
	proxyV1MaxLen = 107
	// Section 2.2: 12 bytes of signature, version and command, family and protocol, two bytes of length.
	proxyV2HeaderLen = 16
	// The specification sets no maximum. The largest address block is 216 bytes (AF_UNIX, section 2.2), and the
	// TLVs that load balancers add are a few hundred bytes; a longer header is refused.
	proxyV2MaxPayload = 2048
	// Section 2.2.5.
	pp2TypeCRC32C = 0x03
)

var (
	proxyV1Prefix = []byte("PROXY ")
	proxyV2Sig    = []byte("\r\n\r\n\x00\r\nQUIT\n")

	errNoProxyHeader = errors.New("no PROXY protocol header")
	crc32cTable      = crc32.MakeTable(crc32.Castagnoli)
)

// proxyHeader is a parsed PROXY protocol header.
type proxyHeader struct {
	// local is true for the LOCAL command of version 2 and UNKNOWN of version 1: the proxy opened the connection
	// itself, for a health check, and the connection's own addresses apply (sections 2.1 and 2.2).
	local  bool
	source netip.AddrPort
}

// readProxyHeader reads one PROXY protocol header of version 1 or 2 from the start of a connection and nothing more.
// The receiver must not guess whether a header is present (section 2), so a connection without one is an error.
func readProxyHeader(br *bufio.Reader) (proxyHeader, error) {
	first, err := br.Peek(1)
	if err != nil {
		return proxyHeader{}, fmt.Errorf("read PROXY protocol header: %w", err)
	}
	switch first[0] {
	case proxyV1Prefix[0]:
		return readProxyV1(br)
	case proxyV2Sig[0]:
		return readProxyV2(br)
	}
	return proxyHeader{}, errNoProxyHeader
}

func readProxyV1(br *bufio.Reader) (proxyHeader, error) {
	line := make([]byte, 0, proxyV1MaxLen)
	for {
		b, err := br.ReadByte()
		if err != nil {
			return proxyHeader{}, fmt.Errorf("read PROXY protocol v1 header: %w", err)
		}
		line = append(line, b)
		if b == '\n' {
			break
		}
		if len(line) == proxyV1MaxLen {
			return proxyHeader{}, errors.New("PROXY protocol v1 header has no CRLF in the first 107 bytes")
		}
	}
	text, ok := bytes.CutSuffix(line, []byte("\r\n"))
	if !ok || !bytes.HasPrefix(text, proxyV1Prefix) || bytes.ContainsAny(text, "\r\n") {
		return proxyHeader{}, errors.New("PROXY protocol v1 header is malformed")
	}
	return parseProxyV1(string(text[len(proxyV1Prefix):]))
}

// parseProxyV1 parses the part after "PROXY ": "TCP4 src dst sport dport", the same with TCP6, or UNKNOWN.
func parseProxyV1(s string) (proxyHeader, error) {
	if s == "UNKNOWN" || strings.HasPrefix(s, "UNKNOWN ") {
		// Section 2.1: the receiver uses the real connection's parameters and ignores the rest of the line.
		return proxyHeader{local: true}, nil
	}
	f := strings.Split(s, " ")
	if len(f) != 5 {
		return proxyHeader{}, errors.New("PROXY protocol v1 header does not have 5 fields")
	}
	src, err := parseV1Addrs(f[0], f[1], f[2])
	if err != nil {
		return proxyHeader{}, err
	}
	sport, ok1 := parsePort(f[3])
	_, ok2 := parsePort(f[4])
	if !ok1 || !ok2 {
		return proxyHeader{}, errors.New("PROXY protocol v1 header has an invalid port")
	}
	return proxyHeader{source: netip.AddrPortFrom(src.Unmap(), sport)}, nil
}

// parseV1Addrs checks the protocol and both addresses of a version 1 header and returns the source address.
func parseV1Addrs(proto, srcText, dstText string) (netip.Addr, error) {
	src, err1 := netip.ParseAddr(srcText)
	dst, err2 := netip.ParseAddr(dstText)
	if err1 != nil || err2 != nil || src.Zone() != "" || dst.Zone() != "" {
		return netip.Addr{}, errors.New("PROXY protocol v1 header has an invalid address")
	}
	switch {
	case proto == "TCP4" && src.Is4() && dst.Is4():
	case proto == "TCP6" && src.Is6() && dst.Is6():
	default:
		return netip.Addr{}, errors.New("PROXY protocol v1 header has an unknown protocol or a wrong address family")
	}
	return src, nil
}

// parsePort parses a decimal port without leading zeros, which section 2.1 forbids.
func parsePort(s string) (uint16, bool) {
	if s == "" || len(s) > 5 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	n := 0
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	if n > 65535 {
		return 0, false
	}
	return uint16(n), true
}

func readProxyV2(br *bufio.Reader) (proxyHeader, error) {
	var hdr [proxyV2HeaderLen]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return proxyHeader{}, fmt.Errorf("read PROXY protocol v2 header: %w", err)
	}
	if !bytes.Equal(hdr[:12], proxyV2Sig) {
		return proxyHeader{}, errors.New("PROXY protocol v2 header has a wrong signature")
	}
	n := int(binary.BigEndian.Uint16(hdr[14:16]))
	if n > proxyV2MaxPayload {
		return proxyHeader{}, fmt.Errorf("PROXY protocol v2 header is %d bytes long, the limit is %d", n, proxyV2MaxPayload)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(br, payload); err != nil {
		return proxyHeader{}, fmt.Errorf("read PROXY protocol v2 header: %w", err)
	}
	return parseProxyV2(hdr, payload)
}

func parseProxyV2(hdr [proxyV2HeaderLen]byte, payload []byte) (proxyHeader, error) {
	if hdr[12]>>4 != 2 {
		return proxyHeader{}, errors.New("PROXY protocol v2 header has a wrong version")
	}
	var addrLen int
	switch hdr[13] {
	case 0x11: // TCP over IPv4: two addresses of 4 bytes, two ports
		addrLen = 12
	case 0x21: // TCP over IPv6: two addresses of 16 bytes, two ports
		addrLen = 36
	}
	local := false
	switch hdr[12] & 0x0f {
	case 0x0:
		// LOCAL: the address block is skipped, whatever its family (section 2.2).
		local = true
		addrLen = 0
	case 0x1:
		if addrLen == 0 {
			return proxyHeader{}, fmt.Errorf("PROXY protocol v2 header has family and protocol 0x%02x; only TCP is accepted", hdr[13])
		}
	default:
		return proxyHeader{}, errors.New("PROXY protocol v2 header has an unknown command")
	}
	if len(payload) < addrLen {
		return proxyHeader{}, errors.New("PROXY protocol v2 header is shorter than its address block")
	}
	if !local {
		if err := checkTLVs(hdr, payload, payload[addrLen:]); err != nil {
			return proxyHeader{}, err
		}
	}
	return proxyHeader{local: local, source: v2Source(hdr[13], payload)}, nil
}

// v2Source returns the source address and port of a PROXY command, or the zero value for LOCAL.
func v2Source(fam byte, payload []byte) netip.AddrPort {
	switch {
	case fam == 0x11 && len(payload) >= 12:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(payload[0:4])), binary.BigEndian.Uint16(payload[8:10]))
	case fam == 0x21 && len(payload) >= 36:
		addr := netip.AddrFrom16([16]byte(payload[0:16])).Unmap()
		return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(payload[32:34]))
	}
	return netip.AddrPort{}
}

// checkTLVs walks the type-length-value entries after the address block. They must fill it exactly, and a CRC32C
// entry must match the header (section 2.2.5).
func checkTLVs(hdr [proxyV2HeaderLen]byte, payload, tlvs []byte) error {
	off := len(payload) - len(tlvs)
	for len(tlvs) > 0 {
		if len(tlvs) < 3 {
			return errors.New("PROXY protocol v2 header ends inside a TLV")
		}
		typ, n := tlvs[0], int(binary.BigEndian.Uint16(tlvs[1:3]))
		if len(tlvs) < 3+n {
			return errors.New("PROXY protocol v2 header has a TLV longer than the header")
		}
		if typ == pp2TypeCRC32C {
			if n != 4 {
				return errors.New("PROXY protocol v2 header has a CRC32C entry of the wrong size")
			}
			if !crcMatches(hdr, payload, off+3) {
				return errors.New("PROXY protocol v2 header fails its CRC32C check")
			}
		}
		tlvs = tlvs[3+n:]
		off += 3 + n
	}
	return nil
}

// crcMatches computes the CRC32C of the whole header with the 4 checksum bytes at payload[at:] set to zero.
func crcMatches(hdr [proxyV2HeaderLen]byte, payload []byte, at int) bool {
	want := binary.BigEndian.Uint32(payload[at : at+4])
	buf := make([]byte, 0, proxyV2HeaderLen+len(payload))
	buf = append(append(buf, hdr[:]...), payload...)
	clear(buf[proxyV2HeaderLen+at : proxyV2HeaderLen+at+4])
	return crc32.Checksum(buf, crc32cTable) == want
}
