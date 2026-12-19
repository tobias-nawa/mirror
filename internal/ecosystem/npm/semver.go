// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"cmp"
	"strconv"
	"strings"
)

// Limits of the version parser of npm (semver 7.8.1, internal/constants.js): a version is at most 256 bytes, and a
// number above 2^53-1 is not a version. semver compares a larger numeric pre-release identifier as text, against
// the semver specification, so such a version is refused here too.
const (
	maxVersionLen = 256
	maxSafeInt    = 1<<53 - 1
)

// semver is a parsed version in the canonical form that the registry uses as a key of "versions":
// MAJOR.MINOR.PATCH with an optional pre-release and no build metadata (https://semver.org/spec/v2.0.0.html).
// semver drops the build metadata when it formats a version, so a key with "+" is not one the registry writes.
type semver struct {
	main [3]uint64
	pre  []string
}

// parseVersion parses a canonical version. Leading zeros, a "v" prefix, build metadata, and empty identifiers are
// refused.
func parseVersion(s string) (semver, bool) {
	if s == "" || len(s) > maxVersionLen {
		return semver{}, false
	}
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	var v semver
	for i, p := range parts {
		n, ok := parseNum(p)
		if !ok {
			return semver{}, false
		}
		v.main[i] = n
	}
	if !hasPre {
		return v, true
	}
	v.pre = strings.Split(pre, ".")
	for _, id := range v.pre {
		if !validPre(id) {
			return semver{}, false
		}
	}
	return v, true
}

// parseNum parses a numeric identifier: digits, no leading zero, at most 2^53-1.
func parseNum(s string) (uint64, bool) {
	if s == "" || !allDigits(s) || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > maxSafeInt {
		return 0, false
	}
	return n, true
}

// validPre checks one pre-release identifier: ASCII letters, digits, and "-"; a numeric one has no leading zero and
// is below 2^53-1.
func validPre(id string) bool {
	if id == "" {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '-') {
			return false
		}
	}
	if !allDigits(id) {
		return true
	}
	n, ok := parseNum(id)
	return ok && n < maxSafeInt
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func (v semver) prerelease() bool { return len(v.pre) > 0 }

// compare orders two versions by semver precedence (https://semver.org/spec/v2.0.0.html#spec-item-11).
func compare(a, b semver) int {
	for i := range a.main {
		if c := cmp.Compare(a.main[i], b.main[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1
	case len(b.pre) == 0:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		if c := comparePre(a.pre[i], b.pre[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a.pre), len(b.pre))
}

// comparePre orders two pre-release identifiers: numbers numerically and below text, text in ASCII order.
func comparePre(x, y string) int {
	xn, yn := allDigits(x), allDigits(y)
	switch {
	case xn && yn:
		if c := cmp.Compare(len(x), len(y)); c != 0 {
			return c
		}
		return strings.Compare(x, y)
	case xn:
		return -1
	case yn:
		return 1
	}
	return strings.Compare(x, y)
}
