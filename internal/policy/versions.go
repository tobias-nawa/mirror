// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"fmt"
	"strings"
)

// VersionKey maps a version to the one form that the package type compares, so that two spellings of one version
// meet one entry. It returns an error for a version the package type refuses. The core passes the rule of each
// package type: version.PEP440Key for PyPI, where "1.0", "1.0.0", and "1.0RC1" against "1.0rc1" are equal
// spellings (https://peps.python.org/pep-0440/#version-matching), and VersionExact for npm and Go modules, whose
// versions compare as text.
type VersionKey func(version string) (string, error)

var errNoVersionKey = errors.New("the package type has no version key")

// VersionExact keeps the version as it is.
func VersionExact(version string) (string, error) {
	return version, nil
}

// collectVersion turns one version of an entry or a grant into its key and adds its error to errs. An empty version
// stays empty: an entry without one names every version, and validate refuses a grant without one.
func collectVersion(errs []error, key VersionKey, v string) (string, []error) {
	if v == "" {
		return "", errs
	}
	out, err := key(v)
	if err != nil {
		return "", append(errs, fmt.Errorf("version %q: %w", v, err))
	}
	return out, errs
}

// matchDenyVersion reports whether a deny entry for version entry blocks the version with key. An entry without
// a "+" also blocks every key that is entry, "+", and more: in PEP 440 that is a local version of the same release
// (https://peps.python.org/pep-0440/#local-version-identifiers), in SemVer build metadata, and in Go
// "+incompatible", each a variant of the version the admin named. Blocking the variants is the safe side. An
// allow entry, an exemption, and a release match only the exact key.
func matchDenyVersion(entry, key string) bool {
	if entry == key {
		return true
	}
	return !strings.Contains(entry, "+") && strings.HasPrefix(key, entry+"+")
}
