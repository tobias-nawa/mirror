// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package rpm is the adapter for RPM repositories, the repositories that dnf, yum, and zypper read
// (createrepo_c(8), https://github.com/rpm-software-management/createrepo_c/blob/master/doc/createrepo_c.8.in).
//
// A mirror of this type serves a tree: the path after /rpm/<mirror>/ is the path below the upstream URL, and every
// folder with repodata/repomd.xml in it is a repository. Requests it answers:
//
//   - <repository>repodata/repomd.xml, and its signature repomd.xml.asc and key repomd.xml.key where the upstream
//     has them. These are metadata, passed through unchanged, so a client that checks the signature
//     (repo_gpgcheck) still can.
//   - <repository>repodata/<file>, a file that repomd.xml lists with its checksum, such as the package list
//     primary.xml.gz. This is a file of the package RepodataPackage, with the checksum as its version.
//   - a file whose name ends in ".rpm", served only when the package list of the nearest repository above it lists
//     it with its checksum. This is a file of the package and version that the list names.
//
// Every other path is refused without asking the upstream. A file that no verified list names is blocked with
// hash-missing. The chain is: repomd.xml, fetched from the upstream, states the checksum of the package list; the
// package list states the checksum of each package. The adapter never builds a path from upstream text: an upstream
// location is only compared with the path the client asked for.
package rpm

import (
	"errors"
	"io"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// Type is the package type name and the first path segment on the repository port.
const Type = "rpm"

// RepodataPackage is the package name of the files in repodata/. "repodata" is a valid RPM name, so a deny entry
// for an RPM of that name also blocks the repository metadata of the mirror; that fails closed.
const RepodataPackage = "repodata"

// The algorithms this adapter puts into ecosystem.File.Hashes: lower-case hex digests, from the checksum elements of
// repomd.xml and the package list. createrepo_c writes sha256 by default and also knows sha512, which openSUSE uses
// (read on 2026-12-21). An older algorithm (md5, sha1, sha224, sha384) gives no hash, so the core blocks the file.
const (
	HashSHA256 = "sha256"
	HashSHA512 = "sha512"
)

// Limits on what the adapter reads from an upstream. Starting values, with what was read on 2026-12-21: the
// repomd.xml of Fedora 44 updates has 7 KB, its package list 100 MB unpacked for about 30,000 packages.
const (
	maxRepomdBytes = 1 << 20
	maxKeyBytes    = 64 << 10
	// maxPrimaryBytes bounds an unpacked package list.
	maxPrimaryBytes = 1 << 30
	// maxPackages bounds the packages of one package list, and so the memory of its index.
	maxPackages = 300_000
	// DefaultMaxListed is the default of types.rpm.max_listed_packages: the packages of all indexes the adapter
	// keeps in memory. SetMaxListed changes it.
	DefaultMaxListed = 600_000
	// maxRootDepth is the number of folders above a package file in which the adapter looks for repodata/. A
	// Fedora package sits two folders below its repository (Packages/<letter>/).
	maxRootDepth = 4
	// absentTTL is how long a folder without repodata/repomd.xml is not asked again.
	absentTTL = 10 * time.Minute
	maxAbsent = 4096
	// maxBuilds bounds the package lists that one mirror reads at once. One read streams up to maxPrimaryBytes
	// through the decompressor and builds an index of up to maxPackages entries; one at a time per mirror bounds
	// that memory and the load on the upstream, and the requests of one mirror cannot hold up another. maxQueued
	// bounds the reads of one mirror that wait.
	maxBuilds = 1
	maxQueued = 4
	// minIdle is how long an index stays safe from eviction after its last use, and how long a list that does not
	// fit is refused before it is read again.
	minIdle = 5 * time.Minute
	// buildTimeout bounds a read whose request has no deadline; the core gives every request one.
	buildTimeout = 2 * time.Minute
)

// The media types of the metadata answers, in ecosystem.Request.Form.
const (
	MediaRepomd    = "text/xml"
	MediaSignature = "application/pgp-signature"
	MediaKeys      = "application/pgp-keys"
	MediaText      = "text/plain; charset=utf-8"
)

// Normalizer maps a package name to the form the policy compares; it has the signature of policy.Normalizer.
type Normalizer func(name string) (string, error)

// VersionRule maps a version to its key and refuses a string that is no version; it has the signature of
// version.RPMKey.
type VersionRule func(version string) (string, error)

// Options configure an Adapter. The layer rules forbid this package to import the policy package and the version
// package, so the core passes their rules.
type Options struct {
	Normalize  Normalizer  // policy.NormalizeRPM
	VersionKey VersionRule // version.RPMKey
	// Now is the clock of the cache of folders without repository metadata; nil means time.Now.
	Now func() time.Time
}

// Adapter is the RPM adapter. It is safe for concurrent use.
type Adapter struct {
	normalize  Normalizer
	versionKey VersionRule
	now        func() time.Time
	indexes    *distro.Cache[*index]
	absent     *distro.Absent
	recent     *recentIndexes
	// maxPackages is maxPackages; a test lowers it.
	maxPackages int
}

var _ ecosystem.Adapter = (*Adapter)(nil)

// New returns the adapter. It refuses options without a normalizer or a version rule.
func New(opts Options) (*Adapter, error) {
	if opts.Normalize == nil || opts.VersionKey == nil {
		return nil, errors.New("rpm: the adapter needs a name normalizer and a version rule")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Adapter{normalize: opts.Normalize, versionKey: opts.VersionKey, now: now,
		indexes: distro.NewCache[*index](distro.CacheOptions{MaxWeight: DefaultMaxListed, MaxBuilds: maxBuilds,
			MaxQueued: maxQueued, Timeout: buildTimeout, MinIdle: minIdle, Now: now}),
		absent: distro.NewAbsent(absentTTL, maxAbsent),
		recent: newRecentIndexes(), maxPackages: maxPackages}, nil
}

// SetMaxListed sets types.rpm.max_listed_packages: the packages of all indexes the adapter keeps in memory.
func (a *Adapter) SetMaxListed(n int) { a.indexes.SetMaxWeight(int64(n)) }

// Type returns "rpm".
func (a *Adapter) Type() string { return Type }

// Rewrites is false: repomd.xml may be signed, and the client checks the checksums of everything below it.
func (a *Adapter) Rewrites() bool { return false }

// Render is never called, because Rewrites is false.
func (a *Adapter) Render(io.Writer, ecosystem.Request, ecosystem.Metadata, map[string]bool, string) error {
	return errors.New("rpm: the metadata of an RPM repository is served unchanged")
}

func notFound(format string, args ...any) error {
	return ecosystem.Errorf(ecosystem.CodeNotFound, format, args...)
}
