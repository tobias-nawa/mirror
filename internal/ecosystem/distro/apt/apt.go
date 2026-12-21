// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package apt is the adapter for APT repositories, the repositories that apt reads on Debian and Ubuntu (Debian
// repository format, https://wiki.debian.org/DebianRepository/Format).
//
// A mirror of this type serves an archive: the path after /apt/<mirror>/ is the path below the upstream URL, the
// URI of a sources.list entry. Requests it answers:
//
//   - InRelease, Release, and Release.gpg of a suite, such as dists/trixie/InRelease. These are metadata, passed
//     through unchanged, so the client still checks the signature with its own keys.
//   - an index file that the Release file of a folder above it lists, such as dists/trixie/main/binary-amd64/
//     Packages.xz, or its by-hash location. This is a file of the package IndexPackage, with its checksum from
//     the Release file as its version.
//   - a file whose name ends in ".deb" or ".udeb", served only when a Packages index of this mirror lists it with its
//     sha256. This is a file of the package and version that the index names.
//
// Every other path is refused without asking the upstream. The chain is: the Release file, fetched from the
// upstream, states the checksum of each index; a Packages index states the checksum of each package. The adapter
// never builds a path from upstream text: a Filename of an index is only compared with the path the client asked
// for.
package apt

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// Type is the package type name and the first path segment on the repository port.
const Type = "apt"

// IndexPackage is the package name of the index files. "dists" is a valid Debian package name, so a deny entry for
// a package of that name also blocks the index files of the mirror; that fails closed.
const IndexPackage = "dists"

// The algorithms this adapter puts into ecosystem.File.Hashes: lower-case hex digests. "Clients must require a
// SHA256 or a SHA512 field" and must not rely on MD5Sum and SHA1 (Debian repository format, "Release" files); a
// file with neither gets no hash, so the core blocks it.
const (
	HashSHA256 = "sha256"
	HashSHA512 = "sha512"
)

// Limits on what the adapter reads from an upstream. Starting values, with what was read on 2026-12-21: the
// InRelease of Ubuntu noble has 256 KB, the one of Debian trixie 140 KB, and the Packages index of Debian trixie
// main for amd64 57 MB unpacked.
const (
	maxReleaseBytes = 4 << 20
	// maxReleaseLine bounds one line of a Release file.
	maxReleaseLine = 64 << 10
	// maxReleaseEntries bounds the files one Release file lists.
	maxReleaseEntries = 65536
	maxSignatureBytes = 64 << 10
	// maxPackagesBytes bounds an unpacked Packages index.
	maxPackagesBytes = 1 << 30
	// maxPackages bounds the stanzas of one Packages index, and so the memory of its index.
	maxPackages = 300_000
	// DefaultMaxIndexPaths is the default of types.apt.max_index_paths.
	DefaultMaxIndexPaths = 1024
	// DefaultMaxListBytes is the default of types.apt.max_list_bytes: the memory of all indexes the adapter keeps.
	// SetMaxListBytes changes it.
	DefaultMaxListBytes = 256 << 20
	// maxReleaseDepth is the number of folders above an index file in which the adapter looks for the Release
	// file. The deepest index of Debian sits five folders below its suite (main/binary-amd64/by-hash/SHA256/).
	maxReleaseDepth = 6
	// indexFetches bounds the Release files that one request for an index fetches; packageFetches the ones that a
	// request for a package fetches to find indexes it does not hold, and packageReads the indexes it reads for
	// that. A client request costs at most these upstream fetches besides the file itself.
	indexFetches   = 2
	packageFetches = 8
	packageReads   = 4
	// absentTTL is how long a folder without a Release file is not asked again.
	absentTTL = 10 * time.Minute
	maxAbsent = 4096
	// maxBuilds bounds the Packages indexes that one mirror reads at once, maxQueued the reads of one mirror that
	// wait, as for RPM (decision 0082). One read streams up to maxPackagesBytes through the decompressor and builds
	// an index of up to maxPackages entries.
	maxBuilds = 1
	maxQueued = 4
	// minIdle is how long an index stays safe from eviction after its last use, and how long an index that does
	// not fit is refused before it is read again.
	minIdle = 5 * time.Minute
	// buildTimeout bounds a read whose request has no deadline; the core gives every request one.
	buildTimeout = 2 * time.Minute
	// recordTimeout bounds the write of an index path to the index log.
	recordTimeout = 10 * time.Second
)

// The media types of the metadata answers, in ecosystem.Request.Form.
const (
	MediaRelease   = "text/plain; charset=utf-8"
	MediaSignature = "application/pgp-signature"
)

// Normalizer maps a package name to the form the policy compares; it has the signature of policy.Normalizer.
type Normalizer func(name string) (string, error)

// VersionRule maps a version to its key and refuses a string that is no version; it has the signature of
// version.DebKey.
type VersionRule func(version string) (string, error)

// IndexPath is the latest index of an index folder: the path of its entry in the Release file. Used marks a record
// made because the index served a package.
type IndexPath struct {
	Dir, Path string
	Used      bool
}

// IndexLog keeps, across restarts, the Packages indexes that clients of a mirror fetched: one path per index
// folder, per mirror and upstream, at most max of them; beyond that the paths that never served a package go
// first, then the ones that served one least recently. The adapter writes only a path that a Release file of the
// upstream listed, and checks a path it reads against the Release file again before it reads the index.
type IndexLog interface {
	// Record stores p. A failure does not stop the request; the implementation reports it.
	Record(ctx context.Context, mirror, upstream string, p IndexPath, max int)
	// Paths returns the stored paths, the ones kept longest first.
	Paths(ctx context.Context, mirror, upstream string, max int) ([]IndexPath, error)
}

// Options configure an Adapter. The layer rules forbid this package to import the policy package and the version
// package, so the core passes their rules.
type Options struct {
	Normalize  Normalizer  // policy.NormalizeAPT
	VersionKey VersionRule // version.DebKey
	// Indexes keeps the fetched indexes across restarts; nil keeps them in memory only.
	Indexes IndexLog
	// Now is the clock of the Valid-Until check and of the cache of folders without a Release file; nil means
	// time.Now.
	Now func() time.Time
}

// Adapter is the APT adapter. It is safe for concurrent use.
type Adapter struct {
	normalize  Normalizer
	versionKey VersionRule
	now        func() time.Time
	indexes    *distro.Cache[*index]
	absent     *missing
	// mismatched holds the indexes that did not match their Release file, also after it was read again.
	mismatched *missing
	state      *state
	readRate   *readRate
	log        IndexLog
	// maxPackages is maxPackages; a test lowers it.
	maxPackages int
}

var (
	_ ecosystem.Adapter  = (*Adapter)(nil)
	_ distro.ListLimiter = (*Adapter)(nil)
)

// New returns the adapter. It refuses options without a normalizer or a version rule.
func New(opts Options) (*Adapter, error) {
	if opts.Normalize == nil || opts.VersionKey == nil {
		return nil, errors.New("apt: the adapter needs a name normalizer and a version rule")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Adapter{normalize: opts.Normalize, versionKey: opts.VersionKey, now: now,
		indexes: distro.NewCache[*index](distro.CacheOptions{MaxWeight: DefaultMaxListBytes, MaxBuilds: maxBuilds,
			MaxQueued: maxQueued, Timeout: buildTimeout, MinIdle: minIdle, Now: now}),
		absent: newMissing(absentTTL), mismatched: newMissing(minIdle), state: newState(DefaultMaxIndexPaths),
		readRate: newReadRate(),
		log:      opts.Indexes, maxPackages: maxPackages}, nil
}

// SetMaxIndexPaths sets types.apt.max_index_paths: the index folders kept per mirror and upstream, in memory and in
// the index log.
func (a *Adapter) SetMaxIndexPaths(n int) { a.state.setMax(n) }

// maxPaths returns the bound of SetMaxIndexPaths.
func (a *Adapter) maxPaths() int {
	a.state.mu.Lock()
	defer a.state.mu.Unlock()
	return a.state.maxFolders
}

// SetMaxListBytes sets types.apt.max_list_bytes: the memory of all indexes the adapter keeps.
func (a *Adapter) SetMaxListBytes(n int64) { a.indexes.SetMaxWeight(n) }

// Type returns "apt".
func (a *Adapter) Type() string { return Type }

// Rewrites is false: the Release file is signed, and the client checks the checksums of everything below it.
func (a *Adapter) Rewrites() bool { return false }

// Render is never called, because Rewrites is false.
func (a *Adapter) Render(io.Writer, ecosystem.Request, ecosystem.Metadata, map[string]bool, string) error {
	return errors.New("apt: the metadata of an APT repository is served unchanged")
}

// Refuse returns the answer for a block or an error: plain text, "<code>: <message>". apt prints the status of a
// failed download and tries the next source; a block gets 403.
func (a *Adapter) Refuse(_ ecosystem.Request, code, message string) ecosystem.Reply {
	return distro.Reply(code, message)
}

func notFound(format string, args ...any) error {
	return ecosystem.Errorf(ecosystem.CodeNotFound, format, args...)
}
