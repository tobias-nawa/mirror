// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"context"
	"errors"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// packageFile returns the version of a package file from the Packages indexes that clients of this mirror fetched,
// newest folder first. The newest index of a folder is read when the cache does not hold it; an older one is used
// only while the cache still holds it, for a client that read its list shortly before the upstream changed it. A
// file no index names gets no hash, so the core blocks it with hash-missing. When an index cannot be read and no
// other names the file, its error is the answer.
func (a *Adapter) packageFile(ctx context.Context, f ecosystem.Fetcher, scope, path string) (ecosystem.Metadata,
	error) {
	df, ok := f.(distro.DecodingFetcher)
	if !ok {
		return ecosystem.Metadata{}, errors.New("apt: the fetcher cannot decompress a Packages index")
	}
	var firstErr error
	for _, d := range a.served.dirs(scope) {
		idx, err := a.packagesIndex(ctx, df, d.refs[0])
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
		} else if p, ok := idx.lookup(path); ok {
			return found(path, p), nil
		}
		for _, ref := range d.refs[1:] {
			if old, ok := a.indexes.Peek(ref.key()); ok {
				if p, ok := old.lookup(path); ok {
					return found(path, p), nil
				}
			}
		}
	}
	if firstErr != nil {
		return ecosystem.Metadata{}, firstErr
	}
	return unlisted(path), nil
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

// packagesIndex returns the index of ref, read once per checksum. Mirrors share an index only when their indexes
// are byte for byte the same.
func (a *Adapter) packagesIndex(ctx context.Context, f distro.DecodingFetcher, ref indexRef) (*index, error) {
	if ref.sum == "" {
		return nil, ecosystem.Errorf(ecosystem.CodeFormatUnsupported,
			"the Release file states no sha256 of the unpacked Packages index")
	}
	if ref.encoding != distro.Plain && ref.encoding != distro.Gzip {
		return nil, ecosystem.Errorf(ecosystem.CodeFormatUnsupported,
			"the upstream offers the Packages index in no form mirror can read; it reads gzip and uncompressed")
	}
	return a.indexes.Get(ctx, ref.key(), func(ctx context.Context) (*index, int64, error) {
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
