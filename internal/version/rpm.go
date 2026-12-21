// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"errors"
	"strings"
)

// ErrRPM is the error RPMKey returns for a string that is not an RPM version.
var ErrRPM = errors.New("not an RPM version: [epoch:]version[-release]")

// maxRPMLen bounds an RPM version with its epoch and release. Starting value.
const maxRPMLen = 256

// maxEpochDigits bounds the epoch. rpm stores it as a 32-bit number (RPMTAG_EPOCH has the type INT32), and nine
// digits always fit.
const maxEpochDigits = 9

// RPMKey returns the key of an RPM version: "epoch:version-release", or "epoch:version" when the string has no
// release, with a missing epoch written as 0 and leading zeros of the epoch removed. "An omitted EPOCH has an
// implicit value of zero" (rpm-version(7), rpm 6.0.2), so "1.0-1" and "0:1.0-1" name one package version. The
// version and the release hold ASCII letters, digits, and the characters . _ + ~ ^ of rpm-version(7); the key keeps
// them as written, so two spellings that rpm compares as equal, such as "1.0" and "1+0", stay two keys.
func RPMKey(v string) (string, error) {
	if v == "" || len(v) > maxRPMLen {
		return "", ErrRPM
	}
	epoch, rest, hasEpoch := strings.Cut(v, ":")
	if !hasEpoch {
		epoch, rest = "0", v
	}
	if epoch == "" || len(epoch) > maxEpochDigits || !isNumber(epoch) {
		return "", ErrRPM
	}
	ver, rel, hasRel := strings.Cut(rest, "-")
	if !rpmPart(ver) || hasRel && !rpmPart(rel) {
		return "", ErrRPM
	}
	key := trimZeros(epoch) + ":" + ver
	if hasRel {
		key += "-" + rel
	}
	if len(key) > maxRPMLen {
		return "", ErrRPM
	}
	return key, nil
}

// rpmPart reports whether s is a version or a release: not empty, of the characters rpmbuild accepts.
func rpmPart(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
		if !alnum && strings.IndexByte("._+~^", c) < 0 {
			return false
		}
	}
	return true
}
