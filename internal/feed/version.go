// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"regexp"
	"strings"

	"github.com/tobias-nawa/mirror/internal/version"
)

// versionKey returns a form of version v of package type typ in which two versions are equal when the client of
// the type treats them as the same version. ok is false when v does not parse; the caller then cannot rule out a
// match. A version longer than a record may list does not parse. Each form only merges spellings the documentation
// of the type calls equal, so a key never makes two different versions equal.
func versionKey(typ, v string) (string, bool) {
	if len(v) > maxVersionLen {
		return "", false
	}
	return typeKey(typ, v)
}

// typeKey is versionKey without the length limit. A key can be a few bytes longer than its version, because NuGet
// adds missing zero parts.
func typeKey(typ, v string) (string, bool) {
	switch typ {
	case "go":
		// A Go version is "v" and a semantic version (https://go.dev/ref/mod#versions); OSV writes it without "v".
		return semverKey(strings.TrimPrefix(v, "v"))
	case "npm", "cargo":
		return semverKey(v)
	case "nuget":
		return nugetKey(v)
	case "pypi":
		k, err := version.PEP440Key(v)
		return k, err == nil
	case "maven":
		return mavenKey(v)
	}
	return "", false
}

// semverKey drops build metadata, which does not take part in precedence (https://semver.org/#spec-item-10); Go
// and Cargo ignore it too (https://doc.rust-lang.org/cargo/reference/manifest.html#the-version-field).
func semverKey(v string) (string, bool) {
	sv, ok := parseSemver(v)
	if !ok {
		return "", false
	}
	key := strings.Join(sv.core[:], ".")
	if len(sv.pre) > 0 {
		key += "-" + strings.Join(sv.pre, ".")
	}
	return key, true
}

// nugetPattern is a NuGet version: one to four numeric parts, a pre-release label, and build metadata.
var nugetPattern = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+){0,3})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$`)

// nugetKey is the normalized form of a NuGet version
// (https://learn.microsoft.com/nuget/concepts/package-versioning#normalized-version-numbers): leading zeros removed,
// missing parts are zero ("1" equals "1.0.0.0"), a zero fourth part omitted, build metadata removed, and the
// pre-release label compared without regard to case. A numeric label part with a leading zero does not parse, so
// "rc.01" and "rc.1" are never taken as different versions.
func nugetKey(v string) (string, bool) {
	m := nugetPattern.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}
	parts := strings.Split(m[1], ".")
	for i := range parts {
		parts[i] = trimZeros(parts[i])
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	if len(parts) == 4 && parts[3] == "0" {
		parts = parts[:3]
	}
	key := strings.Join(parts, ".")
	if m[2] != "" {
		for id := range strings.SplitSeq(m[2], ".") {
			if len(id) > 1 && id[0] == '0' && isDigits(id) {
				return "", false
			}
		}
		key += "-" + strings.ToLower(m[2])
	}
	return key, true
}

// mavenKey reads only versions of dot-separated numbers. Maven compares numbers by value and trims trailing zero
// parts, so "1.0.0" equals "1" (https://maven.apache.org/pom.html#version-order-specification). Its rules for
// qualifiers such as "-ga" or "-final" are not implemented: such a version does not parse.
func mavenKey(v string) (string, bool) {
	parts := strings.Split(v, ".")
	for i, p := range parts {
		if !isDigits(p) {
			return "", false
		}
		parts[i] = trimZeros(p)
	}
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, "."), true
}

// isDigits reports whether s is a non-empty run of ASCII digits.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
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
