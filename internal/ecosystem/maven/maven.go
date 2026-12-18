// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package maven is the adapter for Maven repositories. It speaks the Maven 2 repository layout
// (https://maven.apache.org/repository/layout.html) toward Maven and toward the upstream, and reads and writes the
// repository metadata maven-metadata.xml (https://maven.apache.org/repositories/metadata.html).
//
// Requests it answers, after /maven/<mirror>/, with <group> the groupId with "." as "/":
//
//   - <group>/<artifactId>/maven-metadata.xml, the version list, and its checksum files .md5, .sha1, .sha256,
//     and .sha512, which mirror computes for the list it renders. These are metadata.
//   - <group>/<artifactId>/<version>/<artifactId>-<version>[-<classifier>].<extension>, a file of a version. The
//     extension can have several parts, as in "tar.gz" and "jar.asc". This is a file.
//   - the checksum files of such a file: metadata, with the value the upstream states.
//
// Every other path is refused without asking the upstream: SNAPSHOT versions and their metadata, the metadata of a
// version or a group, and every request but GET and HEAD.
//
// Two jobs belong to the core. It caches the publish times this adapter reads, because one version list can cost
// up to 4096 HEAD requests upstream. And it serves the checksum file of a file computed from the verified bytes it
// serves, not the upstream value this adapter renders.
//
// A source that this adapter gives to a Fetcher is the request path of the document, relative to the upstream URL:
// the layout is the same on both sides.
package maven

import (
	"errors"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Type is the package type name and the first path segment on the repository port.
const Type = "maven"

// The algorithms this adapter puts into ecosystem.File.Hashes, each a lower-case hex digest from the checksum file
// of that name next to the file. A file gets the hash of one of them; see trustedHash.
const (
	HashSHA512 = "sha512"
	HashSHA256 = "sha256"
	HashSHA1   = "sha1"
)

// The media types of the metadata answers, in ecosystem.Request.Form. Maven Central sends maven-metadata.xml as
// text/xml and a checksum file as text/plain (tested with curl on 2026-12-18).
const (
	MediaXML  = "text/xml"
	MediaText = "text/plain"
)

// Normalizer maps a Maven name, "<groupId>:<artifactId>", to the form the policy compares and refuses a name that is
// no Maven name. It has the signature of policy.Normalizer.
type Normalizer func(name string) (string, error)

// VersionRule maps a version to its key and refuses a string that is no version. It has the signature of
// version.MavenKey.
type VersionRule func(version string) (string, error)

// VersionOrder orders two versions: below 0, 0, or above 0. It has the signature of version.MavenCompare.
type VersionOrder func(a, b string) int

// Options configure an Adapter. The layer rules forbid this package to import the policy package and the version
// package, so the core passes their rules.
type Options struct {
	// Normalize is policy.NormalizeMaven. The adapter reports every package in this form.
	Normalize Normalizer
	// VersionKey is version.MavenKey. A version it refuses is not served: it is not listed and its files are not
	// found.
	VersionKey VersionRule
	// Compare is version.MavenCompare. It picks the newest served version for "latest" and "release" of the
	// rendered maven-metadata.xml, and the versions whose publish time the adapter asks for first.
	Compare VersionOrder
}

// Adapter is the Maven adapter. It is safe for concurrent use.
type Adapter struct {
	normalize  Normalizer
	versionKey VersionRule
	compare    VersionOrder
}

var _ ecosystem.Adapter = (*Adapter)(nil)

// New returns the adapter. It refuses options without a name normalizer, a version rule, or a version order.
func New(opts Options) (*Adapter, error) {
	if opts.Normalize == nil || opts.VersionKey == nil || opts.Compare == nil {
		return nil, errors.New("maven: the adapter needs a name normalizer, a version rule, and a version order")
	}
	return &Adapter{normalize: opts.Normalize, versionKey: opts.VersionKey, compare: opts.Compare}, nil
}

// Type returns "maven".
func (a *Adapter) Type() string { return Type }

// Rewrites is true: maven-metadata.xml is not signed, and mirror removes the hidden versions from it.
func (a *Adapter) Rewrites() bool { return true }

func notFound(format string, args ...any) error {
	return ecosystem.Errorf(ecosystem.CodeNotFound, format, args...)
}
