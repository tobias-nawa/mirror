// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"math"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// The value types of docs/use/config-reference.md, Types. Each parse function returns ok false for a value that is
// not of the type; the caller writes the message, which never repeats the value.

var durationUnits = []struct {
	suffix string
	unit   time.Duration
}{{"d", day}, {"h", time.Hour}, {"m", time.Minute}}

// parseDuration reads a whole number and one unit, m, h, or d, or "0" without a unit.
func parseDuration(s string) (time.Duration, bool) {
	if s == "0" {
		return 0, true
	}
	for _, u := range durationUnits {
		if n, ok := strings.CutSuffix(s, u.suffix); ok {
			v, ok := parseWhole(n, int64(math.MaxInt64/u.unit))
			return time.Duration(v) * u.unit, ok
		}
	}
	return 0, false
}

// ParseDuration reads a duration in the form of the config file, such as "90d" or "12h", for a command that takes
// one. ok is false for any other form; the caller writes the message.
func ParseDuration(s string) (d time.Duration, ok bool) { return parseDuration(s) }

// FormatDuration writes d in the form of the config file, in the largest unit that holds it whole.
func FormatDuration(d time.Duration) string { return formatDuration(d) }

// formatDuration writes d in the largest unit that holds it whole, the way the file writes it.
func formatDuration(d time.Duration) string {
	for _, u := range durationUnits {
		if d != 0 && d%u.unit == 0 {
			return strconv.FormatInt(int64(d/u.unit), 10) + u.suffix
		}
	}
	if d == 0 {
		return "0"
	}
	return d.String()
}

// sizeUnits are checked in this order, so "MiB" is not read as a number that ends in "iB".
var sizeUnits = []struct {
	suffix string
	unit   Size
}{{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"TB", 1000 * gB}, {"GB", gB}, {"MB", mB}}

// parseSize reads a whole number and MB, GB, TB (powers of 1000) or MiB, GiB, TiB (powers of 1024).
func parseSize(s string) (Size, bool) {
	for _, u := range sizeUnits {
		if n, ok := strings.CutSuffix(s, u.suffix); ok {
			v, ok := parseWhole(n, int64(math.MaxInt64/u.unit))
			return Size(v) * u.unit, ok
		}
	}
	return 0, false
}

// String writes the size in the largest unit that holds it whole, decimal units first, such as "50GB".
func (z Size) String() string {
	for _, units := range [][]int{{3, 4, 5}, {0, 1, 2}} {
		for _, i := range units {
			u := sizeUnits[i]
			if z != 0 && z%u.unit == 0 {
				return strconv.FormatInt(int64(z/u.unit), 10) + u.suffix
			}
		}
	}
	return strconv.FormatInt(int64(z), 10) + "B"
}

// parsePercent reads a whole number from 0 to 99 and "%".
func parsePercent(s string) (int, bool) {
	n, ok := strings.CutSuffix(s, "%")
	if !ok {
		return 0, false
	}
	v, ok := parseWhole(n, 99)
	if !ok || v < 0 || v > 99 {
		return 0, false
	}
	return int(v), true
}

// parseWhole reads digits without a sign and without a leading zero, up to limit.
func parseWhole(s string, limit int64) (int64, bool) {
	if s == "" || strings.Trim(s, "0123456789") != "" || len(s) > 1 && s[0] == '0' || len(s) > 18 {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil && v <= limit
}

// parseTime reads a date and time with a zone (RFC 3339).
func parseTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

// parseAddr reads an IPv4 or IPv6 address. A host name, a port, and an IPv6 zone are refused: a zone names an
// interface of one host, and the reference allows an address only. An IPv4 address written as IPv6
// ("::ffff:127.0.0.1") is refused too: it is the IPv4 address under a second spelling, which the checks for
// duplicates, "0.0.0.0", and loopback would compare as a different address.
func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil && a.Zone() == "" && !a.Is4In6()
}

// Proxy prefixes may not be wider than these. A client inside a trusted prefix writes its own address into the
// audit log through X-Forwarded-For, so a prefix names the network of the proxies, never a part of the internet: /8
// is the largest private IPv4 block (RFC 1918), and /32 the usual IPv6 allocation
// of a provider (RFC 6177).
const (
	minProxyBits4 = 8
	minProxyBits6 = 32
)

// parseProxy reads an address or a prefix such as "192.0.2.0/28", and returns the message for a value it refuses.
// A prefix with bits set after its length, such as "192.0.2.5/28", is refused: it is unclear whether the address or
// the network was meant.
func parseProxy(s string) (netip.Prefix, string) {
	const msgForm = `must hold IP addresses or prefixes such as "192.0.2.0/28", without host names, ports, zones, ` +
		"IPv4 addresses written as IPv6, or bits after the prefix length."
	if !strings.Contains(s, "/") {
		a, ok := parseAddr(s)
		if !ok {
			return netip.Prefix{}, msgForm
		}
		return netip.PrefixFrom(a, a.BitLen()), ""
	}
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() || p != p.Masked():
		return netip.Prefix{}, msgForm
	case p.Addr().Is4() && p.Bits() < minProxyBits4 || p.Addr().Is6() && p.Bits() < minProxyBits6:
		return netip.Prefix{}, "must not hold a prefix wider than /8 for IPv4 or /32 for IPv6: a client inside " +
			"the prefix could write its own address into the audit log."
	}
	return p, ""
}

// validHostName reports whether s is a DNS name of letters, digits, and hyphens (RFC 1123, 2.1), at most 253
// characters with labels of 1 to 63.
func validHostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if strings.IndexFunc(label, func(r rune) bool { return !isHostChar(r) }) >= 0 {
			return false
		}
	}
	return true
}

func isHostChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-'
}

// parseURL reads an absolute URL with a host and without a user, a password, a query, or a fragment. It returns the
// message for a value it refuses. The caller checks the scheme.
func parseURL(s string) (*url.URL, string) {
	if hasSpaceOrControl(s) || strings.ContainsAny(s, "#?") {
		return nil, "must be a URL without spaces, a query, or a fragment."
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, `must be a URL such as "https://registry.example.com/".`
	}
	if u.User != nil {
		return nil, "must not hold a user or a password. Give a credential as a secret reference."
	}
	if msg := checkURLHost(u.Hostname()); msg != "" {
		return nil, msg
	}
	if p := u.Port(); p != "" {
		if n, ok := parseWhole(p, 65535); !ok || n == 0 {
			return nil, "has a port outside 1 to 65535."
		}
	}
	return u, ""
}

// checkURLHost returns the message for the host of a URL that is neither a host name nor a plain IP address.
func checkURLHost(host string) string {
	a, err := netip.ParseAddr(host)
	switch {
	case err != nil && !validHostName(host):
		return "has a host that is neither a host name nor an IP address."
	case err == nil && (a.Zone() != "" || a.Is4In6()):
		return "has an IP address with a zone, or an IPv4 address written as IPv6. Write the address itself."
	}
	return ""
}

// validPath reports whether s can be a path: not empty, at most 4096 bytes (PATH_MAX in limits.h on Linux), and
// without control characters, which no tool shows and which a path never needs.
func validPath(s string) bool {
	return s != "" && len(s) <= 4096 && strings.IndexFunc(s, unicode.IsControl) < 0
}

func hasSpaceOrControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0
}

// validPackageName reports whether s can be a package name: not empty, and without spaces or control characters.
// Package types differ in what else they allow, so the name is compared as written.
func validPackageName(s string) bool {
	return s != "" && len(s) <= 512 && !hasSpaceOrControl(s)
}

// validVersion reports whether s is one exact version: ASCII letters, digits, and the characters that versions of
// the supported package types use. The characters of ranges and patterns (* < > = ^ ~ , | [ ] ( ) and spaces) are
// refused, so an entry can never cover more than one version.
func validVersion(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return !(isHostChar(r) || strings.ContainsRune(".+_!:", r))
	}) < 0
}

// isASCII reports whether s has no character outside ASCII. A look-alike letter in a package name would make a deny
// entry block nothing, so such a name gets a warning.
func isASCII(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) < 0
}
