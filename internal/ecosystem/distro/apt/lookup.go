// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// packageFile returns the version of a package file from the Packages indexes that clients of this mirror fetched,
// newest folder first. The newest index of a folder is read when the cache does not hold it; an older one is used
// only while the cache still holds it, for a client that read its list shortly before the upstream changed it. When
// no index in memory names the file, the indexes of the index log that are not in memory are checked against their
// Release file and read, so a client with lists from before a restart gets its packages. A file no index names
// gets no hash, so the core blocks it with hash-missing. When an index cannot be read and no other names the file,
// its error is the answer.
func (a *Adapter) packageFile(ctx context.Context, f ecosystem.Fetcher, sc scope, path string) (ecosystem.Metadata,
	error) {
	df, ok := f.(distro.DecodingFetcher)
	if !ok {
		return ecosystem.Metadata{}, errors.New("apt: the fetcher cannot decompress a Packages index")
	}
	p, ok, firstErr := a.inMemory(ctx, df, sc, path)
	if ok {
		return found(path, p), nil
	}
	p, ok, err := a.restored(ctx, df, sc, path)
	if ok {
		return found(path, p), nil
	}
	if firstErr == nil {
		firstErr = err
	}
	if firstErr != nil {
		return ecosystem.Metadata{}, firstErr
	}
	return unlisted(path), nil
}

// inMemory looks path up in the indexes the adapter holds for sc. It returns the first error of an index that
// cannot be read.
func (a *Adapter) inMemory(ctx context.Context, f distro.DecodingFetcher, sc scope, path string) (pkgFile, bool,
	error) {
	var firstErr error
	for _, d := range a.served.dirs(sc.key()) {
		idx, err := a.packagesIndex(ctx, f, sc, d.refs[0])
		if err != nil {
			firstErr = cmp.Or(firstErr, err)
		} else if p, ok := idx.lookup(path); ok {
			return p, true, nil
		}
		for _, ref := range d.refs[1:] {
			if old, ok := a.indexes.Peek(ref.key()); ok {
				if p, ok := old.lookup(path); ok {
					return p, true, nil
				}
			}
		}
	}
	return pkgFile{}, false, firstErr
}

// restored reads the indexes of the index log whose folders the adapter does not hold, each through its Release
// file as a client request would, and looks path up in them. A stored path is checked at most once in absentTTL,
// so a package that no index names does not read the Release files again on every request.
func (a *Adapter) restored(ctx context.Context, f distro.DecodingFetcher, sc scope, path string) (pkgFile, bool,
	error) {
	if a.log == nil {
		return pkgFile{}, false, nil
	}
	paths, err := a.log.Paths(ctx, sc.mirror, sc.upstream)
	if err != nil {
		return pkgFile{}, false, fmt.Errorf("apt: read the index log: %w", err)
	}
	var firstErr error
	for _, stored := range paths {
		folder, _ := splitPath(stored)
		if distro.CheckPath(stored) != nil || a.served.has(sc.key(), folder) ||
			!a.served.tryRestore(sc.key()+stored, a.now()) {
			continue
		}
		l, ok, err := a.findListing(ctx, f, sc, stored)
		if err != nil {
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		dir, ref, isPackages := packagesRef(l)
		if !ok || !isPackages {
			continue
		}
		a.served.add(sc.key(), l.dir+dir, ref)
		idx, err := a.packagesIndex(ctx, f, sc, ref)
		if err != nil {
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		if p, ok := idx.lookup(path); ok {
			return p, true, nil
		}
	}
	return pkgFile{}, false, firstErr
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

func (r indexRef) key() string { return HashSHA256 + ":" + r.sum }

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
