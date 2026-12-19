// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"fmt"
	"strings"
)

// VersionKey maps a version to the one form that the package type compares, so that two spellings of one version
// meet one entry. It returns an error for a version the package type refuses, so an entry that could never match
// stops the policy from loading. The core passes the rules of each package type from the version package. Where
// the key is the version the client resolves, one function is both the deny key and the exact key: PEP440Key for
// PyPI, where "1.0" and "1.0.0" are one version (https://peps.python.org/pep-0440/#version-matching), SemVerKey
// for npm and Cargo, NuGetKey for NuGet, and GoKey for Go modules. Maven resolves a version by the string in its
// repository path, so its exact key is MavenExact, and its deny key MavenKey joins the spellings Maven orders
// alike.
type VersionKey func(version string) (string, error)

var errNoVersionKey = errors.New("the package type has no deny key or no exact key")

// collectVersion turns one version of an entry or a grant into its key and adds its error to errs. An empty version
// stays empty: an entry without one names every version, and validate refuses a grant without one. A "*" gets its
// own error, because an admin who writes one expects a range, and the policy has none.
func collectVersion(errs []error, key VersionKey, v string) (string, []error) {
	if v == "" {
		return "", errs
	}
	if strings.Contains(v, "*") {
		return "", append(errs, fmt.Errorf("version %q: %w", v, errVersionStar))
	}
	out, err := key(v)
	if err != nil {
		return "", append(errs, fmt.Errorf("version %q: %w", v, err))
	}
	return out, errs
}

// matchDenyVersion reports whether a deny entry for version entry blocks the version with key. An entry without
// a "+" also blocks every key that is entry, "+", and more: in PEP 440 that is a local version of the same release
// (https://peps.python.org/pep-0440/#local-version-identifiers), and in Go "+incompatible", each a variant of the
// version the admin named. Blocking the variants is the safe side. An npm key has no "+". An allow entry, an
// exemption, and a release match only the exact key.
func matchDenyVersion(entry, key string) bool {
	if entry == key {
		return true
	}
	return !strings.Contains(entry, "+") && strings.HasPrefix(key, entry+"+")
}
