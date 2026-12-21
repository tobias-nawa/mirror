// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"errors"
	"strings"
)

// ErrDeb is the error DebKey returns for a string that is not a Debian version.
var ErrDeb = errors.New("not a Debian version: [epoch:]upstream_version[-debian_revision]")

// maxDebLen bounds a Debian version with its epoch and revision. Starting value.
const maxDebLen = 256

// DebKey returns the key of a Debian version (Debian Policy 5.6.12): "epoch:upstream_version-debian_revision", or
// "epoch:upstream_version" without a revision, with a missing epoch written as 0 ("It may be omitted, in which
// case zero is assumed") and leading zeros of the epoch removed. The version splits at the last hyphen. The
// upstream version holds letters, digits, and . + ~, and a hyphen only when a revision follows; the revision holds
// letters, digits, and + . ~. The key keeps both as written: Policy treats a missing revision as the revision 0, but
// "1.0" and "1.0-0" stay two keys, as two spellings do for the other types.
func DebKey(v string) (string, error) {
	if v == "" || len(v) > maxDebLen {
		return "", ErrDeb
	}
	epoch, rest, hasEpoch := strings.Cut(v, ":")
	if !hasEpoch {
		epoch, rest = "0", v
	}
	if len(epoch) > maxEpochDigits || !isNumber(epoch) {
		return "", ErrDeb
	}
	upstream, revision := rest, ""
	i := strings.LastIndexByte(rest, '-')
	if i >= 0 {
		upstream, revision = rest[:i], rest[i+1:]
	}
	if !debPart(upstream, true) || i >= 0 && !debPart(revision, false) {
		return "", ErrDeb
	}
	key := trimZeros(epoch) + ":" + rest
	if len(key) > maxDebLen {
		return "", ErrDeb
	}
	return key, nil
}

// debPart reports whether s is an upstream version (with hyphens) or a revision: not empty, of alphanumerics and
// the characters Debian Policy 5.6.12 allows.
func debPart(s string, hyphen bool) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
		if !alnum && strings.IndexByte(".+~", c) < 0 && (!hyphen || c != '-') {
			return false
		}
	}
	return true
}
