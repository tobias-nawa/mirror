// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package cargo is the adapter for Rust crates. It speaks the sparse protocol of the Cargo registry index
// (https://doc.rust-lang.org/cargo/reference/registry-index.html) toward cargo and toward the upstream index.
//
// Requests it answers, after /cargo/<mirror>/: config.json, the index file of one crate ("1/<name>", "2/<name>",
// "3/<c>/<name>", or "<ab>/<cd>/<name>"), and the download of one crate file, "crates/<name>/<version>/download".
// The config.json and the index files are metadata; the download is a file. Every other path, the web API
// included, is refused without asking the upstream.
//
// A source that this adapter gives to a Fetcher is "config.json" or the index path, relative to the upstream index
// URL, or the absolute download URL that the "dl" template of the upstream config.json gives.
package cargo

import (
	"errors"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Type is the package type name and the first path segment on the repository port.
const Type = "cargo"

// HashSHA256 is the only algorithm this adapter puts into ecosystem.File.Hashes: the sha256 of the .crate file, as
// 64 lower-case hex digits, from the "cksum" field of the index line. cargo checks the downloaded file against the
// same value.
const HashSHA256 = "sha256"

// The media types of the metadata answers, in ecosystem.Request.Form. index.crates.io sends its index files as
// text/plain (tested with curl on 2026-12-18); cargo reads the body whatever the type.
const (
	MediaJSON  = "application/json"
	MediaIndex = "text/plain; charset=utf-8"
)

// Normalizer maps a crate name to the form the policy compares and refuses a name that is no crate name. It has
// the signature of policy.Normalizer.
type Normalizer func(name string) (string, error)

// VersionRule maps a version to its key and refuses a string that is no version. It has the signature of
// version.SemVerKey.
type VersionRule func(version string) (string, error)

// Options configure an Adapter. The layer rules forbid this package to import the policy package and the version
// package, so the core passes their rules.
type Options struct {
	// Normalize is the name rule of the policy for Cargo, policy.NormalizeCargo. The adapter reports every crate name in this form, so a
	// policy entry and a request meet one rule. The index treats "-" and "_" and the case of letters as the same
	// name: crates.io refuses a name that differs from another one only there
	// (https://doc.rust-lang.org/cargo/reference/registry-index.html, "Name restrictions").
	Normalize Normalizer
	// VersionKey is version.SemVerKey. The index must list a version once, "ignoring SemVer build metadata"
	// (registry-index.html, "Version uniqueness"); the key drops the build metadata, so the adapter finds two lines
	// of one version by it.
	VersionKey VersionRule
}

// Adapter is the Cargo adapter. It is safe for concurrent use.
type Adapter struct {
	normalize  Normalizer
	versionKey VersionRule
}

var _ ecosystem.Adapter = (*Adapter)(nil)

// New returns the adapter. It refuses options without a normalizer or a version rule.
func New(opts Options) (*Adapter, error) {
	if opts.Normalize == nil || opts.VersionKey == nil {
		return nil, errors.New("cargo: the adapter needs a name normalizer and a version rule")
	}
	return &Adapter{normalize: opts.Normalize, versionKey: opts.VersionKey}, nil
}

// Type returns "cargo".
func (a *Adapter) Type() string { return Type }

// FileHosts names the host of the crate files of index.crates.io: static.crates.io, the host of the "dl" template
// in https://index.crates.io/config.json, read on 2026-12-19. Any other registry names its own in its config.json,
// and mirror does not know it.
func (a *Adapter) FileHosts(host string) []string {
	if host == "index.crates.io" {
		return []string{"static.crates.io"}
	}
	return nil
}

// Rewrites is true: the index is not signed, and mirror removes the lines of hidden versions and points the
// downloads to itself through its own config.json.
func (a *Adapter) Rewrites() bool { return true }

func notFound(format string, args ...any) error {
	return ecosystem.Errorf(ecosystem.CodeNotFound, format, args...)
}
