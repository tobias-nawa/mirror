// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package nuget is the adapter for NuGet packages. It speaks the NuGet server API v3
// (https://learn.microsoft.com/nuget/api/overview) toward dotnet, nuget, and Visual Studio, and toward the upstream.
//
// Requests it answers, after /nuget/<mirror>/:
//
//	index.json                                 the service index of mirror
//	flat/<id>/index.json                       the version list of a package (PackageBaseAddress/3.0.0)
//	flat/<id>/<version>/<id>.<version>.nupkg   a package file
//	registration/<id>/index.json               the package metadata (RegistrationsBaseUrl/3.6.0)
//
// <id> and <version> are in lower case and the version is normalized, as the client writes them. The version list
// and the package metadata are metadata; the .nupkg is a file. Every other path, the .nuspec, search, and publish
// included, is refused without asking the upstream. The service index names only the two resources above, so a
// client that uses it reaches no other server.
//
// The upstream URL is the folder that holds the upstream service index, such as https://api.nuget.org/v3/. The
// adapter reads "index.json" relative to it, then the registration documents and catalog leaves at the absolute
// URLs that the service index and the registration name. It never reads the upstream version list: the
// registration states every version with its publish time, and the core decides each one.
package nuget

import (
	"errors"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Type is the package type name and the first path segment on the repository port.
const Type = "nuget"

// HashSHA512 is the only algorithm this adapter puts into ecosystem.File.Hashes: the SHA-512 of the .nupkg, in
// lower-case hex. It is packageHash of the catalog leaf of the version, where packageHashAlgorithm is SHA512
// (https://learn.microsoft.com/nuget/api/catalog-resource#package-details-catalog-items). The registration does not
// state a hash.
const HashSHA512 = "sha512"

// Normalizer maps a package ID to the form the policy compares and refuses a string that is no package ID. It has
// the signature of policy.Normalizer.
type Normalizer func(name string) (string, error)

// VersionRule maps a version to its key and refuses a string that is no version. It has the signature of
// version.NuGetKey.
type VersionRule func(version string) (string, error)

// Options configure an Adapter. The layer rules forbid this package to import the policy package and the version
// package, so the core passes their rules.
type Options struct {
	// Normalize is policy.NormalizeNuGet. The adapter takes an ID in a path only in its normalized form, the lower
	// case the client sends, and matches the ID of a registration leaf by it.
	Normalize Normalizer
	// VersionKey is version.NuGetKey. The adapter reports every version as its key, the normalized lower-case form
	// that the client puts into the URL of a .nupkg, so the version of a path and of the metadata meet one rule.
	VersionKey VersionRule
}

// Adapter is the NuGet adapter. It is safe for concurrent use.
type Adapter struct {
	normalize  Normalizer
	versionKey VersionRule
}

var _ ecosystem.Adapter = (*Adapter)(nil)

// New returns the adapter. It refuses options without a normalizer or a version rule.
func New(opts Options) (*Adapter, error) {
	if opts.Normalize == nil || opts.VersionKey == nil {
		return nil, errors.New("nuget: the adapter needs a name normalizer and a version rule")
	}
	return &Adapter{normalize: opts.Normalize, versionKey: opts.VersionKey}, nil
}

// Type returns "nuget".
func (a *Adapter) Type() string { return Type }

// Rewrites is true: the metadata is not signed, and mirror removes hidden versions and points every URL to itself.
// The repository signature inside a .nupkg stays, because mirror serves the file byte for byte.
func (a *Adapter) Rewrites() bool { return true }

// key returns the key of a version, and false when the version rule refuses it or gives an unusable key.
func (a *Adapter) key(v string) (string, bool) {
	if len(v) > maxVersionLen {
		return "", false
	}
	k, err := a.versionKey(v)
	return k, err == nil && validKey(k)
}

// sameID reports whether id, as an upstream document writes it, names the package with the normalized ID want.
func (a *Adapter) sameID(id, want string) bool {
	n, err := a.normalize(id)
	return err == nil && n == want
}

func notFound(format string, args ...any) error {
	return ecosystem.Errorf(ecosystem.CodeNotFound, format, args...)
}

// MediaJSON is the media type of every metadata answer, in ecosystem.Request.Form. Every resource of the NuGet V3
// API is a JSON document (https://learn.microsoft.com/nuget/api/overview#resources-and-schema), and nuget.org sends
// the service index, the version list, and the registration as application/json.
const MediaJSON = "application/json"
