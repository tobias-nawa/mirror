// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"regexp"
	"strings"
)

// maxVersionLen bounds a version string. The Go reference sets no limit; the longest form it defines, a
// pseudo-version on a pre-release, is under 100 bytes for a pre-release of 40. Starting value.
const maxVersionLen = 256

// incompatible is the one build suffix the go command keeps in a canonical version
// (https://go.dev/ref/mod#incompatible-versions).
const incompatible = "+incompatible"

// pseudoRE matches the three pseudo-version forms of https://go.dev/ref/mod#pseudo-versions: vX.0.0-T-R,
// vX.Y.Z-pre.0.T-R, and vX.Y.(Z+1)-0.T-R, where T is a UTC time of 14 digits and R a revision.
var pseudoRE = regexp.MustCompile(`^v[0-9]+\.(0\.0-|[0-9]+\.[0-9]+-([^+]*\.)?0\.)` +
	`[0-9]{14}-[A-Za-z0-9]+(\+incompatible)?$`)

// semver is a parsed canonical version: "v", a Semantic Versioning 2.0.0 version with all three numbers, and no
// build metadata except "+incompatible" (https://go.dev/ref/mod#versions, https://semver.org/spec/v2.0.0.html).
type semver struct {
	major, minor, patch string // decimal digits without a leading zero
	pre                 []string
	incompatible        bool
}

// parseVersion parses a canonical version. Any other form is refused: the go command asks a proxy for .mod and
// .zip only by canonical version, and mirror resolves no branch, tag, or commit name for the client.
func parseVersion(v string) (semver, bool) {
	if len(v) > maxVersionLen || !strings.HasPrefix(v, "v") {
		return semver{}, false
	}
	var s semver
	rest := v[1:]
	if r, ok := strings.CutSuffix(rest, incompatible); ok {
		s.incompatible = true
		rest = r
	}
	if strings.Contains(rest, "+") {
		return semver{}, false // other build metadata is not canonical
	}
	core, pre, hasPre := strings.Cut(rest, "-")
	nums := strings.Split(core, ".")
	if len(nums) != 3 {
		return semver{}, false
	}
	for _, n := range nums {
		if !isNumber(n) {
			return semver{}, false
		}
	}
	s.major, s.minor, s.patch = nums[0], nums[1], nums[2]
	if hasPre {
		s.pre = strings.Split(pre, ".")
		for _, id := range s.pre {
			if !isPreID(id) {
				return semver{}, false
			}
		}
	}
	if s.incompatible && (s.major == "0" || s.major == "1") {
		return semver{}, false // +incompatible marks major version 2 or higher only
	}
	return s, true
}

// isNumber reports a numeric identifier of Semantic Versioning: digits, and no leading zero unless it is "0".
func isNumber(s string) bool {
	if s == "" || len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isPreID reports a pre-release identifier: [0-9A-Za-z-]+, and a numeric one has no leading zero.
func isPreID(s string) bool {
	if s == "" {
		return false
	}
	digits := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case '0' <= c && c <= '9':
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', c == '-':
			digits = false
		default:
			return false
		}
	}
	return !digits || isNumber(s)
}

// isPseudo reports whether v is a pseudo-version.
func isPseudo(v string) bool {
	return pseudoRE.MatchString(v)
}

// compareVersions orders two parsed versions by Semantic Versioning precedence (section 11): build metadata does
// not count, and a pre-release sorts before its release.
func compareVersions(a, b semver) int {
	for _, p := range [][2]string{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if c := compareNumbers(p[0], p[1]); c != 0 {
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
		if c := comparePreIDs(a.pre[i], b.pre[i]); c != 0 {
			return c
		}
	}
	return compareInts(len(a.pre), len(b.pre))
}

// compareNumbers compares two numbers without a leading zero, of any length.
func compareNumbers(a, b string) int {
	if c := compareInts(len(a), len(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// comparePreIDs compares two pre-release identifiers: numeric ones by value, others in ASCII order, and a
// numeric one before any other.
func comparePreIDs(a, b string) int {
	an, bn := isNumber(a), isNumber(b)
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

func compareInts(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
