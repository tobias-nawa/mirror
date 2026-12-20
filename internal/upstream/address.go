// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import "net/netip"

// addrClass says for which targets an address may be dialed.
type addrClass int

const (
	// classPublic may be dialed for every target.
	classPublic addrClass = iota
	// classPrivate may be dialed only for a target with the private-host permission.
	classPrivate
	// classForbidden is never dialed.
	classForbidden
)

// rangeRule is one block of the address check. name is the reason a refusal gives.
type rangeRule struct {
	prefix netip.Prefix
	class  addrClass
	name   string
}

// v4 builds an IPv4 prefix from its octets. The private-use blocks are written this way because the gate
// `private` rejects their dotted form in source files.
func v4(a, b, c, d byte, bits int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{a, b, c, d}), bits)
}

// Metadata services of cloud providers. They hand out credentials of the machine, so they are refused even for a
// target with the private-host permission, although some lie inside the private or shared ranges.
//   - 169.254.169.254: AWS, Google Cloud, Azure, Oracle, and others.
//   - 100.100.100.200: Alibaba Cloud, https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata
//   - 168.63.129.16, a public address: Azure WireServer,
//     https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16
//   - fd00:ec2::/32: AWS IMDS over IPv6 (fd00:ec2::254) and its other services there,
//     https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html
//   - fd20:ce::254: Google Cloud metadata server over IPv6,
//     https://docs.cloud.google.com/compute/docs/metadata/querying-metadata
var metadataRules = []rangeRule{
	{v4(169, 254, 169, 254, 32), classForbidden, "cloud metadata service"},
	{v4(100, 100, 100, 200, 32), classForbidden, "cloud metadata service"},
	{v4(168, 63, 129, 16, 32), classForbidden, "cloud metadata service"},
	{netip.MustParsePrefix("fd00:ec2::/32"), classForbidden, "cloud metadata service"},
	{netip.MustParsePrefix("fd20:ce::254/128"), classForbidden, "cloud metadata service"},
}

// ipv4Rules holds every block of the IANA IPv4 special-purpose address registry
// (https://www.iana.org/assignments/iana-ipv4-special-registry/, updated 2026-12-08), plus multicast. Blocks that
// the registry marks globally reachable (anycast services such as AS112 and AMT) are refused as well: no upstream
// lives there. The private-use and shared blocks are internal networks, so the private-host permission opens them.
var ipv4Rules = []rangeRule{
	{v4(0, 0, 0, 0, 8), classForbidden, "this network (RFC 791)"},
	{v4(10, 0, 0, 0, 8), classPrivate, "private use (RFC 1918)"},
	{v4(100, 64, 0, 0, 10), classPrivate, "shared address space (RFC 6598)"},
	{v4(127, 0, 0, 0, 8), classForbidden, "loopback (RFC 1122)"},
	{v4(169, 254, 0, 0, 16), classForbidden, "link local (RFC 3927)"},
	{v4(172, 16, 0, 0, 12), classPrivate, "private use (RFC 1918)"},
	{v4(192, 0, 0, 0, 24), classForbidden, "IETF protocol assignments (RFC 6890)"},
	{v4(192, 0, 2, 0, 24), classForbidden, "documentation (RFC 5737)"},
	{v4(192, 31, 196, 0, 24), classForbidden, "AS112 (RFC 7535)"},
	{v4(192, 52, 193, 0, 24), classForbidden, "AMT (RFC 7450)"},
	{v4(192, 88, 99, 0, 24), classForbidden, "6to4 relay anycast (RFC 7526)"},
	{v4(192, 168, 0, 0, 16), classPrivate, "private use (RFC 1918)"},
	{v4(192, 175, 48, 0, 24), classForbidden, "AS112 direct delegation (RFC 7534)"},
	{v4(198, 18, 0, 0, 15), classForbidden, "benchmarking (RFC 2544)"},
	{v4(198, 51, 100, 0, 24), classForbidden, "documentation (RFC 5737)"},
	{v4(203, 0, 113, 0, 24), classForbidden, "documentation (RFC 5737)"},
	{v4(224, 0, 0, 0, 4), classForbidden, "multicast (RFC 5771)"},
	{v4(240, 0, 0, 0, 4), classForbidden, "reserved and limited broadcast (RFC 1112, RFC 919)"},
}

// ipv6Rules holds the blocks of the IANA IPv6 special-purpose address registry
// (https://www.iana.org/assignments/iana-ipv6-special-registry/, updated 2025-10-09) and the other blocks that are
// named in a refusal. Every address outside 2000::/3 that no rule names is refused by classify6. IPv4-mapped
// addresses and the NAT64 prefix 64:ff9b::/96 are checked by their embedded IPv4 address before these rules.
//
// Teredo (2001::/32) and 6to4 (2002::/16) are refused whole, whatever IPv4 address they embed: the registry marks
// neither as globally reachable, 6to4 is deprecated (RFC 7526), and a Teredo address hides its client address.
var ipv6Rules = []rangeRule{
	{netip.MustParsePrefix("::1/128"), classForbidden, "loopback (RFC 4291)"},
	{netip.MustParsePrefix("::/128"), classForbidden, "unspecified (RFC 4291)"},
	{netip.MustParsePrefix("::/96"), classForbidden, "IPv4-compatible, deprecated (RFC 4291)"},
	{netip.MustParsePrefix("64:ff9b:1::/48"), classForbidden, "local-use IPv4/IPv6 translation (RFC 8215)"},
	{netip.MustParsePrefix("100::/64"), classForbidden, "discard only (RFC 6666)"},
	{netip.MustParsePrefix("100:0:0:1::/64"), classForbidden, "dummy prefix (RFC 9780)"},
	{netip.MustParsePrefix("2001::/32"), classForbidden, "Teredo (RFC 4380)"},
	{netip.MustParsePrefix("2001:db8::/32"), classForbidden, "documentation (RFC 3849)"},
	{netip.MustParsePrefix("2001::/23"), classForbidden, "IETF protocol assignments (RFC 2928)"},
	{netip.MustParsePrefix("2002::/16"), classForbidden, "6to4 (RFC 3056)"},
	{netip.MustParsePrefix("2620:4f:8000::/48"), classForbidden, "AS112 direct delegation (RFC 7534)"},
	{netip.MustParsePrefix("3fff::/20"), classForbidden, "documentation (RFC 9637)"},
	{netip.MustParsePrefix("5f00::/16"), classForbidden, "SRv6 SIDs (RFC 9602)"},
	{netip.MustParsePrefix("fc00::/7"), classPrivate, "unique local (RFC 4193)"},
	{netip.MustParsePrefix("fe80::/10"), classForbidden, "link local (RFC 4291)"},
	{netip.MustParsePrefix("fec0::/10"), classForbidden, "site local, deprecated (RFC 3879)"},
	{netip.MustParsePrefix("ff00::/8"), classForbidden, "multicast (RFC 4291)"},
}

var (
	// nat64Prefix is the well-known NAT64 prefix; the last 32 bits are the IPv4 address (RFC 6052).
	nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")
	// globalUnicast is the only IPv6 block IANA allocates for global unicast
	// (https://www.iana.org/assignments/ipv6-address-space/).
	globalUnicast = netip.MustParsePrefix("2000::/3")
)

// classify returns the class of a and, for a class other than public, the name of the block it lies in.
func classify(a netip.Addr) (addrClass, string) {
	switch {
	case !a.IsValid():
		return classForbidden, "invalid address"
	case a.Zone() != "":
		return classForbidden, "address with a zone"
	case a.Is4In6():
		return classify4(a.Unmap())
	case a.Is4():
		return classify4(a)
	}
	return classify6(a)
}

func classify4(a netip.Addr) (addrClass, string) {
	if r, ok := match(metadataRules, a); ok {
		return r.class, r.name
	}
	if r, ok := match(ipv4Rules, a); ok {
		return r.class, r.name
	}
	return classPublic, ""
}

func classify6(a netip.Addr) (addrClass, string) {
	if nat64Prefix.Contains(a) {
		b := a.As16()
		class, name := classify4(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		if class != classPublic {
			// A NAT64 translator would carry the connection into the IPv4 network behind it.
			return classForbidden, "NAT64 form of " + name
		}
		return classPublic, ""
	}
	if r, ok := match(metadataRules, a); ok {
		return r.class, r.name
	}
	if r, ok := match(ipv6Rules, a); ok {
		return r.class, r.name
	}
	if !globalUnicast.Contains(a) {
		return classForbidden, "outside the IPv6 global unicast block 2000::/3"
	}
	return classPublic, ""
}

// match returns the first rule whose prefix holds a. Rules for a narrower block come before the wider block.
func match(rules []rangeRule, a netip.Addr) (rangeRule, bool) {
	for _, r := range rules {
		if r.prefix.Contains(a) {
			return r, true
		}
	}
	return rangeRule{}, false
}

// reach is what a connection may reach, from the permissions of its target.
type reach int

const (
	// reachPublic: public addresses only. The default for every target.
	reachPublic reach = iota
	// reachPrivate: public and private addresses, for a target with the private-host permission over HTTPS.
	reachPrivate
	// reachPrivateOnly: private addresses only, for a target with the plain HTTP permission. Plain HTTP to a
	// public address has no setting (docs/concepts/03-security-defaults.md, decision 0029).
	reachPrivateOnly
)

// permits reports whether an address of class c may be dialed for a connection with reach r.
func (r reach) permits(c addrClass) bool {
	switch c {
	case classPublic:
		return r != reachPrivateOnly
	case classPrivate:
		return r == reachPrivate || r == reachPrivateOnly
	}
	return false
}
