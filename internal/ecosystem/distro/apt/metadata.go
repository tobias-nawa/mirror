// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// Metadata fetches what answers req. A Release file or its signature is read and passed through; for an index
// file, it returns the checksum that the Release file above it states; for a package, the one version that names
// the file, with its checksum when a verified Packages index states one.
func (a *Adapter) Metadata(ctx context.Context, f ecosystem.Fetcher, req ecosystem.Request) (ecosystem.Metadata,
	error) {
	if err := distro.CheckPath(req.Path); err != nil {
		return ecosystem.Metadata{}, ecosystem.Errorf(ecosystem.CodeNotFound, "%v", err)
	}
	if req.Kind == ecosystem.KindMetadata {
		limit := int64(maxReleaseBytes)
		if req.Form == MediaSignature {
			limit = maxSignatureBytes
		}
		raw, err := fetchAll(ctx, f, req.Path, limit)
		return ecosystem.Metadata{Raw: raw}, err
	}
	if req.Mirror == "" || req.Upstream == "" {
		return ecosystem.Metadata{}, errors.New("apt: the request names no mirror and upstream")
	}
	sc := scope{mirror: req.Mirror, upstream: req.Upstream}
	if req.Package == IndexPackage {
		return a.indexFile(ctx, f, sc, req.Path)
	}
	return a.packageFile(ctx, f, sc, req.Path)
}

// scope is the mirror and the upstream URL of a request. What the adapter remembers is kept per scope, so the
// requests of one mirror never change the answers of another.
type scope struct{ mirror, upstream string }

func (sc scope) key() string { return sc.mirror + "\x00" + sc.upstream + "\x00" }

// fetchAll fetches the document at path, at most limit bytes.
func fetchAll(ctx context.Context, f ecosystem.Fetcher, path string, limit int64) ([]byte, error) {
	body, err := f.Get(ctx, distro.Source(path), "")
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return ecosystem.ReadAll(body, limit, "the document")
}

// listing is an entry of a Release file: the folder of the Release file and the path of the entry below it.
type listing struct {
	dir, path string
	entry     entry
	rel       release
}

// reqState is what one client request may still do and what it read: the upstream fetches of Release files it may
// still make, the indexes it may still read, and the Release files it read, by folder.
type reqState struct {
	sc       scope
	fetches  int
	reads    int
	releases map[string]releaseRead
	checked  map[string]bool // the folders inMemory checked
}

type releaseRead struct {
	rel   release
	found bool
}

func newReqState(sc scope, fetches, reads int) *reqState {
	return &reqState{sc: sc, fetches: fetches, reads: reads, releases: map[string]releaseRead{},
		checked: map[string]bool{}}
}

// errBudget is the answer when a request used up its upstream fetches before it found the indexes it needs.
var errBudget = ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable,
	"mirror reached its limit of upstream fetches for one request before it found the index; retry in a minute")

// indexFile returns the version of an index file: the IndexPackage at its checksum from the Release file. A file
// that the Release file does not list gets no hash, so the core blocks it with hash-missing. A Packages index is
// remembered for the packages of the mirror.
func (a *Adapter) indexFile(ctx context.Context, f ecosystem.Fetcher, sc scope, path string) (ecosystem.Metadata,
	error) {
	l, ok, err := a.findListing(ctx, f, newReqState(sc, indexFetches, 0), path)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	if !ok {
		return unlisted(path), nil
	}
	file := ecosystem.File{Path: path, Source: distro.Source(path), Hashes: l.entry.hashes()}
	version := l.entry.sha256
	if version == "" {
		version = l.entry.sha512
	}
	if dir, ref, ok := packagesRef(l); ok && a.state.add(sc.key(), dir, ref) {
		a.record(ctx, sc, IndexPath{Dir: dir, Path: ref.listed})
	}
	return oneFile(IndexPackage, version, file), nil
}

// record writes p to the index log, apart from the request: a client that leaves must not undo it.
func (a *Adapter) record(ctx context.Context, sc scope, p IndexPath) {
	if a.log == nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	a.log.Record(rctx, sc.mirror, sc.upstream, p, a.maxPaths())
	a.state.storedChanged(sc.key())
}

// findListing finds the Release file of the index at path and the entry that names it, by its path or by its
// by-hash location. It asks the suite folder first, then the folders below it, nearest first, within the fetches
// rq may still make. A folder without InRelease and Release is passed over, and so is a Release file that lists no
// file with a sha256 or sha512, such as the per-component Release files of Debian; any other failure ends the
// search, so that an upstream error never makes another Release file decide. The first Release file with checksums
// decides: when it does not list the path, the path is not listed.
func (a *Adapter) findListing(ctx context.Context, f ecosystem.Fetcher, rq *reqState, path string) (listing, bool,
	error) {
	for _, dir := range releaseDirs(path) {
		rel, found, err := a.releaseIn(ctx, f, rq, dir)
		if err != nil {
			return listing{}, false, err
		}
		if !found {
			continue
		}
		rpath := strings.TrimPrefix(path, dir)
		if e, ok := rel.entries[rpath]; ok {
			return listing{dir: dir, path: rpath, entry: e, rel: rel}, true, nil
		}
		if p, ok := rel.byHashPath(rpath); ok {
			return listing{dir: dir, path: p, entry: rel.entries[p], rel: rel}, true, nil
		}
		return listing{}, false, nil
	}
	return listing{}, false, nil
}

// releaseIn returns InRelease, or else Release, of the folder dir: the one rq read before, or one it fetches while
// it may; past that it returns errBudget. It reports false when the folder has neither with checksums. A folder whose upstream answers 404 is not
// asked again for absentTTL, from the first miss. What the adapter remembers about folders is kept per mirror and
// upstream, so the requests of one mirror never change the answers of another.
func (a *Adapter) releaseIn(ctx context.Context, f ecosystem.Fetcher, rq *reqState, dir string) (release, bool,
	error) {
	if r, ok := rq.releases[dir]; ok {
		return r.rel, r.found, nil
	}
	for _, name := range []string{inReleaseName, releaseName} {
		key := rq.sc.key() + dir + name
		if a.absent.has(key, a.now()) {
			continue
		}
		if rq.fetches <= 0 {
			return release{}, false, errBudget
		}
		rq.fetches--
		raw, err := fetchAll(ctx, f, dir+name, maxReleaseBytes)
		if errors.Is(err, ecosystem.ErrNotFound) {
			a.absent.miss(key, a.now())
			continue
		}
		if err != nil {
			return release{}, false, err
		}
		rel, err := a.checkRelease(raw)
		if err != nil {
			return release{}, false, err
		}
		if len(rel.entries) == 0 {
			a.absent.miss(key, a.now())
			continue
		}
		rq.releases[dir] = releaseRead{rel: rel, found: true}
		a.state.addRelease(rq.sc.key(), dir)
		return rel, true, nil
	}
	rq.releases[dir] = releaseRead{}
	return release{}, false, nil
}

// maxFutureTime is how far the Date of a Release file may lie ahead of the clock of mirror: the default of
// Acquire::Max-FutureTime in apt.conf(5), 10 seconds (https://manpages.debian.org/unstable/apt/apt.conf.5.en.html).
const maxFutureTime = 10 * time.Second

// checkRelease parses a Release file and refuses one that is expired, or dated more than maxFutureTime ahead, on
// the clock of mirror. apt names no tolerance for Valid-Until, so mirror allows none.
func (a *Adapter) checkRelease(raw []byte) (release, error) {
	rel, err := parseRelease(raw)
	if err != nil {
		return release{}, &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable,
			Msg: "the upstream Release file cannot be read", Err: err}
	}
	now := a.now()
	if !rel.validUntil.IsZero() && now.After(rel.validUntil) {
		return release{}, ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable,
			"the upstream Release file expired at %s", rel.validUntil.Format("2006-01-02 15:04 UTC"))
	}
	if rel.date.After(now.Add(maxFutureTime)) {
		return release{}, ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable,
			"the upstream Release file is dated %s, in the future", rel.date.Format("2006-01-02 15:04 UTC"))
	}
	return rel, nil
}

// byHashPath returns the entry path that a by-hash location names: <folder>/by-hash/<algorithm>/<hex> stands for
// the entry of that checksum in the same folder (Debian repository format, "Acquire-By-Hash"). The algorithm must
// be SHA256 or SHA512 and match the length of the checksum.
func (rel release) byHashPath(rpath string) (string, bool) {
	rest, sum := splitPath(rpath)
	rest = strings.TrimSuffix(rest, "/")
	rest, alg := splitPath(rest)
	folder, ok := strings.CutSuffix(rest, byHashDir+"/")
	if !ok || !(alg == "SHA256" && len(sum) == 64 || alg == "SHA512" && len(sum) == 128) {
		return "", false
	}
	for _, p := range rel.byHash[sum] {
		if dir, _ := splitPath(p); dir == folder {
			return p, true
		}
	}
	return "", false
}

// packagesRef returns the Packages index that an index entry belongs to, when it is one: its folder below the
// mirror and the index the adapter reads. The adapter reads the gzip file when the Release file lists one, else the
// file the client asked for, which may be in an encoding mirror cannot read. It does not read an uncompressed index
// that the client did not ask for: Debian lists the checksum of the uncompressed index without serving the file.
// When the Release file sets Acquire-By-Hash, the adapter reads the file at its by-hash location, which keeps its
// content when the upstream publishes a new index. The checksum is that of the uncompressed index, which the
// Release file must list; the entry of the uncompressed index is how the adapter finds the index again.
func packagesRef(l listing) (string, indexRef, bool) {
	dir, name := splitPath(l.path)
	stem, _, _ := strings.Cut(name, ".")
	if stem != "Packages" {
		return "", indexRef{}, false
	}
	read := name
	if _, ok := l.rel.entries[dir+"Packages.gz"]; ok {
		read = "Packages.gz"
	}
	ref := indexRef{path: l.dir + dir + read, sum: l.rel.entries[dir+"Packages"].sha256,
		listed: l.dir + dir + "Packages"}
	ref.encoding, _ = distro.EncodingOf(read)
	if e := l.rel.entries[dir+read]; l.rel.acquireByHash {
		switch {
		case e.sha256 != "":
			ref.path = l.dir + dir + byHashDir + "/SHA256/" + e.sha256
		case e.sha512 != "":
			ref.path = l.dir + dir + byHashDir + "/SHA512/" + e.sha512
		}
	}
	return l.dir + dir, ref, true
}

func oneFile(pkg, version string, file ecosystem.File) ecosystem.Metadata {
	return ecosystem.Metadata{Versions: []ecosystem.Version{{Package: pkg, Version: version,
		Files: []ecosystem.File{file}}}}
}

// unlisted returns the version of a file that no verified list names: no hash, so the core blocks it with
// hash-missing. The name and version are fixed: the path comes from the client, and nothing the client wrote
// becomes a package name or a version.
func unlisted(path string) ecosystem.Metadata {
	return oneFile(IndexPackage, "0", ecosystem.File{Path: path, Source: distro.Source(path)})
}
