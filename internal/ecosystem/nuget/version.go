// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"cmp"
	"strconv"
	"strings"
)

// nver is a parsed version key: three or four release numbers without leading zeros and the parts of the label.
type nver struct {
	release []string
	label   []string
}

// parseKey parses a key of VersionKey: "1.2.3", "1.2.3.4" with a fourth number that is not 0, or either with "-"
// and a label of dot-separated parts of lower-case letters, digits, and "-", where no part of digits has a leading
// zero and no part is "-" and digits. The adapter checks every key it gets, so a version rule that returns
// something else cannot put it into a URL, and two keys are equal exactly when compareKeys finds them equal.
func parseKey(k string) (nver, bool) {
	if k == "" || len(k) > maxVersionLen+16 {
		return nver{}, false
	}
	release, label, hasLabel := strings.Cut(k, "-")
	v := nver{release: strings.Split(release, ".")}
	if len(v.release) < 3 || len(v.release) > 4 || len(v.release) == 4 && v.release[3] == "0" {
		return nver{}, false
	}
	for _, p := range v.release {
		if !digits(p) || len(p) > 1 && p[0] == '0' {
			return nver{}, false
		}
	}
	if !hasLabel {
		return v, true
	}
	v.label = strings.Split(label, ".")
	for _, p := range v.label {
		if !labelPart(p) {
			return nver{}, false
		}
	}
	return v, true
}

// labelPart checks one part of the label of a key.
func labelPart(p string) bool {
	if p == "" || strings.ContainsFunc(p, func(r rune) bool {
		return !('a' <= r && r <= 'z' || '0' <= r && r <= '9' || r == '-')
	}) {
		return false
	}
	return !(len(p) > 1 && p[0] == '0' && digits(p) || p[0] == '-' && digits(p[1:]))
}

// digits reports whether s is a non-empty run of ASCII digits.
func digits(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

func validKey(k string) bool {
	_, ok := parseKey(k)
	return ok
}

// compareKeys orders two valid keys by NuGet's precedence (VersionComparer.cs in NuGet.Versioning): the release
// numbers, a missing fourth number counting as 0, then a version with a label before the same version without
// one, then the label part by part. It returns -1, 0, or 1. An invalid key sorts first.
func compareKeys(a, b string) int {
	x, okA := parseKey(a)
	y, okB := parseKey(b)
	if !okA || !okB {
		return compareBool(okA, okB)
	}
	for i := range 4 {
		if c := compareNumbers(part(x.release, i), part(y.release, i)); c != 0 {
			return c
		}
	}
	if len(x.label) == 0 || len(y.label) == 0 {
		return compareBool(len(x.label) == 0, len(y.label) == 0)
	}
	for i := 0; i < len(x.label) && i < len(y.label); i++ {
		if c := compareLabel(x.label[i], y.label[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(x.label), len(y.label))
}

// part is the release number i, and "0" for a missing fourth number.
func part(release []string, i int) string {
	if i < len(release) {
		return release[i]
	}
	return "0"
}

// compareNumbers compares two runs of digits without leading zeros.
func compareNumbers(a, b string) int {
	if len(a) != len(b) {
		return cmp.Compare(len(a), len(b))
	}
	return strings.Compare(a, b)
}

// compareLabel compares two parts of a label as CompareRelease in VersionComparer.cs does: two numbers by value, a
// number before a word, and two words without regard to case. A part is a number when int.TryParse of .NET reads
// it: digits within the 32-bit range, as a key has no sign. The parts of a key are in lower case, and their
// characters sort in the same order with and without case folding.
func compareLabel(a, b string) int {
	na, numA := labelNumber(a)
	nb, numB := labelNumber(b)
	switch {
	case numA && numB:
		return cmp.Compare(na, nb)
	case numA || numB:
		return compareBool(!numA, !numB)
	}
	return strings.Compare(a, b)
}

func labelNumber(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 32)
	return n, err == nil && digits(s)
}

// compareBool orders false before true.
func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}
