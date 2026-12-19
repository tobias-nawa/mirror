// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"errors"
	"regexp"
	"strings"
)

// maxSemVerLen is the longest version node-semver parses, MAX_LENGTH in internal/constants.js
// (https://github.com/npm/node-semver/blob/main/internal/constants.js).
const maxSemVerLen = 256

var (
	// ErrSemVer is the error SemVerKey returns for a string that is not a SemVer 2.0.0 version.
	ErrSemVer = errors.New("not a SemVer 2.0.0 version")
	// ErrGo is the error GoKey returns for a string that is not a canonical Go module version.
	ErrGo = errors.New("not a canonical Go module version")
)

// semVerPattern is the pattern semver.org suggests for a SemVer 2.0.0 version
// (https://semver.org/#is-there-a-suggested-regular-expression-regex-to-check-a-semver-string), with [0-9] for \d.
// The groups are the major, minor, and patch numbers, the pre-release, and the build metadata.
var semVerPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
	`(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?` +
	`(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)

// SemVerKey returns the key of an npm version: a SemVer 2.0.0 version as the registry stores it, without a leading
// "v" or "=" and without whitespace, which only the loose parser of node-semver strips. The build metadata is
// dropped, because it takes no part in precedence (https://semver.org/#spec-item-10), so "1.2.3+build" is "1.2.3".
func SemVerKey(v string) (string, error) {
	if len(v) > maxSemVerLen {
		return "", ErrSemVer
	}
	m := semVerPattern.FindStringSubmatch(v)
	if m == nil {
		return "", ErrSemVer
	}
	key, _, _ := strings.Cut(v, "+")
	return key, nil
}

// GoKey returns the key of a Go module version: the version itself, which must be canonical, "v" and then a SemVer
// 2.0.0 version (https://go.dev/ref/mod#go-mod-file-ident). The go command removes build metadata except
// "+incompatible" (https://go.dev/ref/mod#versions), which marks a major version of 2 or more without a go.mod file
// (https://go.dev/ref/mod#non-module-compat), so other build metadata, and "+incompatible" on v0 or v1, is refused.
// The key keeps "+incompatible": the deny rule of the policy matches it as a variant of the version without it.
func GoKey(v string) (string, error) {
	rest, ok := strings.CutPrefix(v, "v")
	if !ok || len(v) > maxSemVerLen {
		return "", ErrGo
	}
	m := semVerPattern.FindStringSubmatch(rest)
	if m == nil || m[5] != "" && (m[5] != "incompatible" || m[1] == "0" || m[1] == "1") {
		return "", ErrGo
	}
	return v, nil
}
