// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package version holds the version rules of the package types whose versions are equal in more than one
// spelling. It imports only the standard library, so the policy, the feed, and the core compare versions by one rule.
package version

import (
	"errors"
	"regexp"
	"strings"
)

// maxLen bounds a version, as the feed bounds one in a record. The longest version on the pages of requests and
// botocore on pypi.org had 11 bytes on 2026-12-18. Starting value.
const maxLen = 256

// ErrPEP440 is the error PEP440Key returns for a string that is not a PEP 440 version.
var ErrPEP440 = errors.New("not a PEP 440 version")

// pep440Pattern is the pattern of a version in PEP 440, Appendix B
// (https://peps.python.org/pep-0440/#appendix-b-parsing-version-strings-with-regular-expressions), matched
// without regard to case after surrounding whitespace is removed.
var pep440Pattern = regexp.MustCompile(`^(?i)v?` +
	`(?:([0-9]+)!)?` + // epoch
	`([0-9]+(?:\.[0-9]+)*)` + // release
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]+)?)?` + // pre-release
	`(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]+)?)?` + // post release
	`(?:[-_.]?(dev)[-_.]?([0-9]+)?)?` + // development release
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`) // local version

// pep440Pre maps each spelling of a pre-release tag to its normal form.
var pep440Pre = map[string]string{
	"a": "a", "alpha": "a", "b": "b", "beta": "b", "c": "rc", "rc": "rc", "pre": "rc", "preview": "rc",
}

// PEP440Key returns the form of a PyPI version in which two versions are equal exactly when PEP 440 calls them
// equal (https://peps.python.org/pep-0440/#normalization): lower case, no "v", integers without leading zeros, one
// spelling and separator per part, implicit numbers written as 0. The trailing zeros of the release are dropped,
// because releases compare with zero padding, so "1.0" equals "1.0.0"
// (https://peps.python.org/pep-0440/#version-matching). The local version label stays, "." between its segments;
// its numeric segments compare as integers and lose their leading zeros
// (https://peps.python.org/pep-0440/#local-version-identifiers). Surrounding whitespace is ignored.
func PEP440Key(v string) (string, error) {
	if len(v) > maxLen {
		return "", ErrPEP440
	}
	m := pep440Pattern.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return "", ErrPEP440
	}
	for i := range m {
		m[i] = strings.ToLower(m[i])
	}
	var b strings.Builder
	if m[1] != "" && trimZeros(m[1]) != "0" {
		b.WriteString(trimZeros(m[1]) + "!")
	}
	release := strings.Split(m[2], ".")
	for i := range release {
		release[i] = trimZeros(release[i])
	}
	for len(release) > 1 && release[len(release)-1] == "0" {
		release = release[:len(release)-1]
	}
	b.WriteString(strings.Join(release, "."))
	b.WriteString(pep440Suffix(m))
	return b.String(), nil
}

// pep440Suffix is the normal form of the pre-release, post release, development release, and local version parts
// of a match of pep440Pattern.
func pep440Suffix(m []string) string {
	var b strings.Builder
	if m[3] != "" {
		b.WriteString(pep440Pre[m[3]] + number(m[4]))
	}
	switch {
	case m[5] != "":
		b.WriteString(".post" + trimZeros(m[5]))
	case m[6] != "":
		b.WriteString(".post" + number(m[7]))
	}
	if m[8] != "" {
		b.WriteString(".dev" + number(m[9]))
	}
	if m[10] != "" {
		segs := strings.FieldsFunc(m[10], func(r rune) bool { return r == '-' || r == '_' || r == '.' })
		for i, s := range segs {
			if isDigits(s) {
				segs[i] = trimZeros(s)
			}
		}
		b.WriteString("+" + strings.Join(segs, "."))
	}
	return b.String()
}

// number is an optional number of a version part: absent means 0.
func number(s string) string {
	if s == "" {
		return "0"
	}
	return trimZeros(s)
}

// isDigits reports whether a segment of a local label, which is never empty, is all ASCII digits.
func isDigits(s string) bool {
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// trimZeros removes leading zeros from a run of digits and keeps one zero for zero.
func trimZeros(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}
