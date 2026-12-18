// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package pypi is the adapter for Python packages. It speaks the simple repository API
// (https://packaging.python.org/en/latest/specifications/simple-repository-api/) toward pip and uv, and reads the
// JSON form of that API (PEP 691, with the fields of PEP 700) from the upstream.
//
// Requests it answers, after /pypi/<mirror>/: simple/ (the project list), simple/<project>/ (the project page, as
// JSON or HTML), files/<project>/<filename> (a distribution file), and files/<project>/<filename>.metadata (its
// core metadata, PEP 658 and PEP 714). The project list and the project pages are metadata; the rest are files.
// Every other path is refused without asking the upstream.
package pypi

import (
	"errors"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Type is the package type name and the first path segment on the repository port.
const Type = "pypi"

// HashSHA256 is the only algorithm this adapter puts into ecosystem.File.Hashes: the sha256 of the file, as 64
// lower-case hex digits. The specification recommends sha256
// (https://packaging.python.org/en/latest/specifications/simple-repository-api/), and a file without one has no
// hash for mirror.
const HashSHA256 = "sha256"

// Normalizer maps a project name to its normalized form (https://peps.python.org/pep-0503/#normalized-names) and
// refuses a name that holds a character a project name cannot hold. It has the signature of policy.Normalizer.
type Normalizer func(name string) (string, error)

// VersionKey maps a version to the form in which two spellings of one version are equal, and refuses a string that
// is no version. It has the signature of version.PEP440Key.
type VersionKey func(version string) (string, error)

// Adapter is the PyPI adapter. It is safe for concurrent use.
type Adapter struct {
	normalize  Normalizer
	versionKey VersionKey
}

var _ ecosystem.Adapter = (*Adapter)(nil)

// Options configure an Adapter.
type Options struct {
	// Normalize is the name rule of the policy for PyPI. The core passes the same function to the policy and to
	// the adapter, so a file name and a policy entry are matched by one rule. The layer rules forbid this package
	// to import the policy package and the version package.
	Normalize Normalizer
	// VersionKey is the version rule of the policy for PyPI, version.PEP440Key. The adapter groups the files of a
	// project page by the key of the version in their names and reports the key as the version, so "1.0" and
	// "1.0.0" are one version, as PEP 440 says, and the core decides them once.
	VersionKey VersionKey
}

// New returns the adapter. It refuses options without a normalizer or a version key.
func New(opts Options) (*Adapter, error) {
	if opts.Normalize == nil || opts.VersionKey == nil {
		return nil, errors.New("pypi: the adapter needs a name normalizer and a version key")
	}
	return &Adapter{normalize: opts.Normalize, versionKey: opts.VersionKey}, nil
}

// Type returns "pypi".
func (a *Adapter) Type() string { return Type }

// Rewrites is true: the simple API has no signed metadata, and mirror points every file URL to itself.
func (a *Adapter) Rewrites() bool { return true }

// sameName reports whether name, as written in a file name or an upstream document, names project.
func (a *Adapter) sameName(name, project string) bool {
	n, err := a.normalize(name)
	return err == nil && n == project
}
