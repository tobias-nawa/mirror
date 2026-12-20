// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"cmp"
	"strings"
)

// semver is a version in SemVer 2.0.0 (https://semver.org). Numbers stay decimal text without leading zeros, so a
// number of any length compares without overflow. Build metadata does not take part in precedence and is dropped.
type semver struct {
	core [3]string
	pre  []string
}

// parseSemver parses s by the grammar of SemVer 2.0.0. It takes no leading "v": the schema writes SEMVER versions
// without it (https://ossf.github.io/osv-schema/#affectedrangestype-field).
func parseSemver(s string) (semver, bool) {
	var v semver
	s, build, hasBuild := strings.Cut(s, "+")
	if hasBuild && !identifiers(build, false) {
		return v, false
	}
	core, pre, hasPre := strings.Cut(s, "-")
	if hasPre {
		if !identifiers(pre, true) {
			return v, false
		}
		v.pre = strings.Split(pre, ".")
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		if !isNumeric(p) {
			return v, false
		}
		v.core[i] = p
	}
	return v, true
}

// identifiers checks a dot-separated list of pre-release (pre is true) or build identifiers: each is non-empty and
// holds only [0-9A-Za-z-]. A numeric pre-release identifier has no leading zero.
func identifiers(s string, pre bool) bool {
	for id := range strings.SplitSeq(s, ".") {
		if id == "" {
			return false
		}
		digits := true
		for _, c := range []byte(id) {
			switch {
			case c >= '0' && c <= '9':
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-':
				digits = false
			default:
				return false
			}
		}
		if pre && digits && !isNumeric(id) {
			return false
		}
	}
	return true
}

// isNumeric reports whether s is "0" or a run of digits that does not start with "0".
func isNumeric(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// compareSemver orders a and b by precedence (https://semver.org/#spec-item-11) and returns -1, 0, or 1.
func compareSemver(a, b semver) int {
	for i := range a.core {
		if c := compareNumbers(a.core[i], b.core[i]); c != 0 {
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
		if c := compareIdentifiers(a.pre[i], b.pre[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a.pre), len(b.pre))
}

// compareIdentifiers orders two pre-release identifiers: numeric ones by value, others in ASCII order, and a
// numeric one before any other.
func compareIdentifiers(a, b string) int {
	an, bn := isNumeric(a), isNumeric(b)
	switch {
	case an && bn:
		return compareNumbers(a, b)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

// compareNumbers orders two decimal numbers without leading zeros: the longer one is larger.
func compareNumbers(a, b string) int {
	if c := cmp.Compare(len(a), len(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}
