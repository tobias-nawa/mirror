// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"errors"
	"strings"
)

// ErrNuGet is the error NuGetKey returns for a string that is not a NuGet version.
var ErrNuGet = errors.New("not a NuGet version")

// maxNuGetLen bounds a NuGet version. nuget.org takes at most 64 characters
// (https://learn.microsoft.com/nuget/reference/nuspec#version); other servers set their own limit. Starting value.
const maxNuGetLen = 256

// maxNuGetPart is the largest number of a release part, in decimal: NuGet reads each part into an int and refuses
// a larger one (NuGetVersionFactory.cs in NuGet.Versioning, TryGetNormalizedVersion).
const maxNuGetPart = "2147483647"

// NuGetKey returns the key of a NuGet version: its normalized form in lower case, which the flat container of the
// NuGet server API uses in its URLs and its version list
// (https://learn.microsoft.com/nuget/api/package-base-address-resource).
// The normalized form removes leading zeros, writes missing parts as 0, leaves out a fourth part that is 0, and
// drops build metadata (https://learn.microsoft.com/nuget/concepts/package-versioning#normalized-version-numbers).
// The pre-release label is lower case, because NuGet compares it without regard to case (VersionComparer.cs in
// NuGet.Versioning). So "1.0", "1.00.0.0", and "1.0.0+build" are "1.0.0", and "1.0.0-Beta" is "1.0.0-beta".
//
// It accepts what NuGetVersion.TryParse accepts, without white space: one to four release parts of digits, each at
// most 2147483647; a label of dot-separated ASCII letters, digits, and "-", with no numeric part that has a leading
// zero; and build metadata of the same characters. It also refuses a label part such as "-1", see nugetParts.
func NuGetKey(v string) (string, error) {
	if len(v) > maxNuGetLen {
		return "", ErrNuGet
	}
	rest, meta, hasMeta := strings.Cut(v, "+")
	if hasMeta && !nugetParts(meta, false) {
		return "", ErrNuGet
	}
	release, label, hasLabel := strings.Cut(rest, "-")
	if hasLabel && !nugetParts(label, true) {
		return "", ErrNuGet
	}
	parts, ok := nugetRelease(release)
	if !ok {
		return "", ErrNuGet
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	if len(parts) == 4 && parts[3] == "0" {
		parts = parts[:3]
	}
	key := strings.Join(parts, ".")
	if hasLabel {
		key += "-" + strings.ToLower(label)
	}
	// Padding to three parts can make the key longer than the version; the bound holds for the key too, so that
	// the key of a key is itself.
	if len(key) > maxNuGetLen {
		return "", ErrNuGet
	}
	return key, nil
}

// nugetRelease splits the release into one to four numbers without leading zeros, each at most maxNuGetPart.
func nugetRelease(release string) ([]string, bool) {
	parts := strings.Split(release, ".")
	if len(parts) > 4 {
		return nil, false
	}
	for i, p := range parts {
		if !isNumber(p) {
			return nil, false
		}
		parts[i] = trimZeros(p)
		if len(parts[i]) > len(maxNuGetPart) || len(parts[i]) == len(maxNuGetPart) && parts[i] > maxNuGetPart {
			return nil, false
		}
	}
	return parts, true
}

// nugetParts checks a label or build metadata: dot-separated parts of ASCII letters, digits, and "-", none empty.
// A numeric part of a label must not have a leading zero; one of build metadata may (IsValidPart in
// SemanticVersionFactory.cs of NuGet.Versioning). A label part of "-" and digits is refused too: NuGet reads it
// with int.TryParse as a negative number (CompareRelease in VersionComparer.cs), so "-01" and "-1" would be one
// version under two keys.
func nugetParts(s string, label bool) bool {
	for _, p := range strings.Split(s, ".") {
		if p == "" || strings.ContainsFunc(p, notNuGetChar) {
			return false
		}
		if label && (len(p) > 1 && p[0] == '0' && isNumber(p) || p[0] == '-' && isNumber(p[1:])) {
			return false
		}
	}
	return true
}

// notNuGetChar reports whether r may not appear in a label or build metadata.
func notNuGetChar(r rune) bool {
	return !('0' <= r && r <= '9' || 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || r == '-')
}

// isNumber reports whether s is a non-empty run of ASCII digits.
func isNumber(s string) bool {
	return s != "" && isDigits(s)
}
