// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"errors"
	"regexp"
)

// ErrOCI is the error OCIKey returns for a string that is neither an OCI tag nor a sha256 digest.
var ErrOCI = errors.New("not an OCI tag or a sha256 digest")

// ociRef is a tag of the OCI distribution specification ("Pulling manifests"), at most 128 characters, or a sha256
// digest in its canonical form, the only digest mirror checks.
var ociRef = regexp.MustCompile(`^(?:[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}|sha256:[0-9a-f]{64})$`)

// OCIKey returns the key of an OCI reference: the tag or the digest as it is. A tag is case-sensitive and has no
// order, so an entry names one tag or one digest exactly.
func OCIKey(v string) (string, error) {
	if !ociRef.MatchString(v) {
		return "", ErrOCI
	}
	return v, nil
}
