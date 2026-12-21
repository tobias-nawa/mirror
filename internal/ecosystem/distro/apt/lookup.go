// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// errMismatch is the answer for an index that did not match its Release file, also after the Release file was
// read again; mirror does not read it again for minIdle.
var errMismatch = ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable,
	"the Packages index of the upstream does not match its Release file; retry later")

// packageFile returns the version of a package file from the Packages indexes of this mirror. It looks in the
// indexes the adapter holds, then in the indexes of the index log that it does not hold, then in the indexes that
// the Release files it knows list for the component and architecture of the file; see found. A file that no index
// names gets no hash, so the core blocks it with hash-missing. When an index cannot be read, or the request used up
// its upstream fetches, and no index names the file, that error is the answer.
func (a *Adapter) packageFile(ctx context.Context, f ecosystem.Fetcher, sc scope, path string) (ecosystem.Metadata,
	error) {
	df, ok := f.(distro.DecodingFetcher)
	if !ok {
		return ecosystem.Metadata{}, errors.New("apt: the fetcher cannot decompress a Packages index")
	}
	rq := newReqState(sc, packageFetches, packageReads)
	var firstErr error
	for _, step := range []func(context.Context, distro.DecodingFetcher, *reqState, string) (hit, error){
		a.inMemory, a.restored, a.discovered} {
		h, err := step(ctx, df, rq, path)
		if h.ok {
			a.markUsed(ctx, sc, h.dir)
			return found(path, h.p), nil
		}
		firstErr = cmp.Or(firstErr, err)
	}
	if firstErr != nil {
		return ecosystem.Metadata{}, firstErr
	}
	return unlisted(path), nil
}

// hit is the package of a file and the folder of the index that names it.
type hit struct {
	p   pkgFile
	dir string
	ok  bool
}

// inMemory looks path up in the folders the adapter holds for the scope of rq: first in the newest indexes the cache
// holds, then, within the reads rq may still make, in the other newest ones, the ones of the component and
// architecture of the file first. An older index of a folder is used last, only while the cache holds it, and only
// when the newest index of its folder was looked at, so that a package that the newest index names with a new
// checksum never gets the old one. It notes the folders it checked in rq.
func (a *Adapter) inMemory(ctx context.Context, f distro.DecodingFetcher, rq *reqState, path string) (hit, error) {
	folders := a.state.folders(rq.sc.key())
	var rest []folder
	seen := map[string]bool{}
	for _, d := range folders {
		rq.checked[d.dir] = true
		idx, ok := a.indexes.Peek(d.refs[0].key())
		if !ok {
			rest = append(rest, d)
			continue
		}
		seen[d.dir] = true
		if p, ok := idx.lookup(path); ok {
			return hit{p, d.dir, true}, nil
		}
	}
	slices.SortStableFunc(rest, func(x, y folder) int { return relevance(y.dir, path) - relevance(x.dir, path) })
	var firstErr error
	for _, d := range rest {
		h, err := a.readFolder(ctx, f, rq, d.dir, d.refs[0], path)
		if h.ok {
			return h, nil
		}
		seen[d.dir] = err == nil
		firstErr = cmp.Or(firstErr, err)
	}
	for _, d := range folders {
		for _, ref := range d.refs[1:] {
			if idx, ok := a.indexes.Peek(ref.key()); ok && seen[d.dir] {
				if p, ok := idx.lookup(path); ok {
					return hit{p, d.dir, true}, nil
				}
			}
		}
	}
	return hit{}, firstErr
}

// readFolder looks path up in the index ref of the folder dir: in the cache, or else in a read within the reads rq
// may still make and the read rate of its mirror.
func (a *Adapter) readFolder(ctx context.Context, f distro.DecodingFetcher, rq *reqState, dir string, ref indexRef,
	path string) (hit, error) {
	idx, ok := a.indexes.Peek(ref.key())
	if !ok {
		if rq.reads <= 0 {
			return hit{}, errBudget
		}
		if !a.readRate.allow(rq.sc.mirror, a.now()) {
			return hit{}, errReadRate
		}
		rq.reads--
		var err error
		if idx, err = a.indexOf(ctx, f, rq, ref); err != nil {
			return hit{}, err
		}
	}
	if p, ok := idx.lookup(path); ok {
		return hit{p, dir, true}, nil
	}
	return hit{}, nil
}

// markUsed records that the folder dir served a package, in memory and, at most once a minute, in the index log.
func (a *Adapter) markUsed(ctx context.Context, sc scope, dir string) {
	if listed, write := a.state.markUsed(sc.key(), dir, a.now()); write {
		a.record(ctx, sc, IndexPath{Dir: dir, Path: listed, Used: true})
	}
}

// indexOf returns the index of ref. When the index does not match its checksum, the upstream published a new one
// since the Release file was read: the adapter reads the Release file again and the index it lists now. An index
// that still does not match is refused for minIdle without a new read, so that a request for any file name does
// not download it again.
func (a *Adapter) indexOf(ctx context.Context, f distro.DecodingFetcher, rq *reqState, ref indexRef) (*index,
	error) {
	if a.mismatched.has(rq.sc.key()+ref.path+"\x00"+ref.sum, a.now()) {
		return nil, errMismatch
	}
	idx, err := a.packagesIndex(ctx, f, rq.sc, ref)
	if !errors.Is(err, errPackagesSum) {
		return idx, err
	}
	a.mismatched.miss(rq.sc.key()+ref.path+"\x00"+ref.sum, a.now())
	delete(rq.releases, releaseDirOf(ref))
	l, ok, lerr := a.findListing(ctx, f, rq, ref.listed)
	if lerr != nil {
		return nil, lerr
	}
	dir, next, isPackages := packagesRef(l)
	if !ok || !isPackages || next == ref {
		return nil, errMismatch
	}
	idx, err = a.packagesIndex(ctx, f, rq.sc, next)
	if errors.Is(err, errPackagesSum) {
		a.mismatched.miss(rq.sc.key()+next.path+"\x00"+next.sum, a.now())
		return nil, errMismatch
	}
	if err == nil {
		a.state.add(rq.sc.key(), dir, next)
	}
	return idx, err
}

// releaseDirOf returns the folder whose Release file listed ref: the first folder in which the adapter looks.
func releaseDirOf(ref indexRef) string {
	dirs := releaseDirs(ref.listed)
	if len(dirs) == 0 {
		return ""
	}
	return dirs[0]
}

// found returns the version of a package file that an index names.
func found(path string, p pkgFile) ecosystem.Metadata {
	if p.name == "" {
		return unlisted(path)
	}
	file := ecosystem.File{Path: path, Source: distro.Source(path)}
	if p.sha256 != "" {
		file.Hashes = append(file.Hashes, ecosystem.Hash{Algorithm: HashSHA256, Value: p.sha256})
	}
	if p.sha512 != "" {
		file.Hashes = append(file.Hashes, ecosystem.Hash{Algorithm: HashSHA512, Value: p.sha512})
	}
	return oneFile(p.name, p.version, file)
}

// packagesIndex returns the index of ref, read once per checksum, with the build bounds of the mirror and upstream
// of sc. Mirrors share an index only when their indexes are byte for byte the same.
func (a *Adapter) packagesIndex(ctx context.Context, f distro.DecodingFetcher, sc scope, ref indexRef) (*index,
	error) {
	if ref.sum == "" {
		return nil, ecosystem.Errorf(ecosystem.CodeFormatUnsupported,
			"the Release file states no sha256 of the unpacked Packages index")
	}
	if ref.encoding != distro.Plain && ref.encoding != distro.Gzip {
		return nil, ecosystem.Errorf(ecosystem.CodeFormatUnsupported,
			"the upstream offers the Packages index in no form mirror can read; it reads gzip and uncompressed")
	}
	return a.indexes.Get(ctx, sc.key(), ref.key(), func(ctx context.Context) (*index, int64, error) {
		body, err := f.GetDecoded(ctx, distro.Source(ref.path), ref.encoding, maxPackagesBytes)
		if err != nil {
			return nil, 0, err
		}
		defer body.Close()
		idx, err := a.parsePackages(body, ref.sum)
		if err != nil {
			return nil, 0, indexError(err)
		}
		return idx, idx.weight(), nil
	})
}

// indexError keeps an error that has a code and gives any other one the code upstream-unavailable.
func indexError(err error) error {
	var ee *ecosystem.Error
	if errors.As(err, &ee) {
		return err
	}
	return &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable,
		Msg: "the Packages index of the upstream cannot be read", Err: err}
}
