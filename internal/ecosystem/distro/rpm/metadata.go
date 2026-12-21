// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

import (
	"context"
	"errors"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// Metadata fetches what answers req. repomd.xml and its signature and key are read and passed through; for a file,
// it returns the one version that names the file, with its checksum when a verified list states one.
func (a *Adapter) Metadata(ctx context.Context, f ecosystem.Fetcher, req ecosystem.Request) (ecosystem.Metadata,
	error) {
	if err := distro.CheckPath(req.Path); err != nil {
		return ecosystem.Metadata{}, ecosystem.Errorf(ecosystem.CodeNotFound, "%v", err)
	}
	switch {
	case req.Kind == ecosystem.KindMetadata && strings.HasSuffix(req.Path, repomdName):
		raw, _, err := fetchRepomd(ctx, f, repositoryOf(req.Path))
		return ecosystem.Metadata{Raw: raw}, err
	case req.Kind == ecosystem.KindMetadata:
		raw, err := fetchAll(ctx, f, req.Path, maxKeyBytes)
		return ecosystem.Metadata{Raw: raw}, err
	case req.Package == RepodataPackage:
		return a.repodataFile(ctx, f, req.Path)
	}
	return a.packageFile(ctx, f, req)
}

// fetchAll fetches the document at path, at most limit bytes.
func fetchAll(ctx context.Context, f ecosystem.Fetcher, path string, limit int64) ([]byte, error) {
	body, err := f.Get(ctx, distro.Source(path), "")
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return ecosystem.ReadAll(body, limit, "the document")
}

// fetchRepomd fetches and parses repomd.xml of the repository folder root.
func fetchRepomd(ctx context.Context, f ecosystem.Fetcher, root string) ([]byte, repomd, error) {
	raw, err := fetchAll(ctx, f, root+repodataDir+repomdName, maxRepomdBytes)
	if err != nil {
		return nil, repomd{}, err
	}
	md, err := parseRepomd(raw)
	if err != nil {
		return nil, repomd{}, &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable,
			Msg: "the upstream repomd.xml cannot be read", Err: err}
	}
	return raw, md, nil
}

// repodataFile returns the version of a file in repodata/: its checksum from repomd.xml of the same repository.
func (a *Adapter) repodataFile(ctx context.Context, f ecosystem.Fetcher, path string) (ecosystem.Metadata, error) {
	_, md, err := fetchRepomd(ctx, f, repositoryOf(path))
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	_, name := splitPath(path)
	file := ecosystem.File{Path: path, Source: distro.Source(path)}
	version := "0"
	if e, ok := md.byName[name]; ok {
		if alg, sum, ok := e.Checksum.hash(); ok {
			file.Hashes = []ecosystem.Hash{{Algorithm: alg, Value: sum}}
			version = sum
		}
	}
	return oneFile(RepodataPackage, version, file), nil
}

func oneFile(pkg, version string, file ecosystem.File) ecosystem.Metadata {
	return ecosystem.Metadata{Versions: []ecosystem.Version{{Package: pkg, Version: version,
		Files: []ecosystem.File{file}}}}
}

// packageFile returns the version of an .rpm file from the package list of the nearest repository above it. A
// folder whose repomd.xml the upstream does not have is passed over; any other failure ends the search, so that an
// upstream error never makes a repository further up decide. What the adapter remembers about folders is kept per
// mirror and upstream, so the requests of one mirror never change the answers of another.
func (a *Adapter) packageFile(ctx context.Context, f ecosystem.Fetcher, req ecosystem.Request) (ecosystem.Metadata,
	error) {
	df, ok := f.(distro.DecodingFetcher)
	if !ok {
		return ecosystem.Metadata{}, errors.New("rpm: the fetcher cannot decompress a package list")
	}
	if req.Mirror == "" || req.Upstream == "" {
		return ecosystem.Metadata{}, errors.New("rpm: the request names no mirror and upstream")
	}
	scope := req.Mirror + "\x00" + req.Upstream + "\x00"
	for _, root := range distro.Dirs(req.Path, maxRootDepth) {
		if a.absent.Has(scope+root, a.now()) {
			continue
		}
		_, md, err := fetchRepomd(ctx, f, root)
		if errors.Is(err, ecosystem.ErrNotFound) {
			a.absent.Miss(scope+root, a.now())
			continue
		}
		if err != nil {
			return ecosystem.Metadata{}, err
		}
		a.absent.Present(scope + root)
		return a.listed(ctx, df, scope, root, md, req.Path)
	}
	return unlisted(req.Path), nil
}

// listed returns the version of the file at path from the package list of the repository at root: the list that
// repomd.xml names now, or, when that list does not name the file at all, one that the adapter read for the same
// repository of the same mirror before.
func (a *Adapter) listed(ctx context.Context, f distro.DecodingFetcher, scope, root string, md repomd,
	path string) (ecosystem.Metadata, error) {
	href, _ := locationIn(root, path)
	idx, err := a.primaryIndex(ctx, f, scope, root, md)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	p, ok := idx.lookup(href)
	if !ok {
		p, ok = a.recent.lookup(a.indexes, scope+root, href)
	}
	if !ok || p.name == "" {
		return unlisted(path), nil
	}
	file := ecosystem.File{Path: path, Source: distro.Source(path)}
	if p.sum != "" {
		file.Hashes = []ecosystem.Hash{{Algorithm: p.alg, Value: p.sum}}
	}
	return oneFile(p.name, p.version, file), nil
}

// primaryIndex returns the index of the package list that md names, read once per checksum of the list. The
// index is keyed by the checksum of its content, which repomd.xml of the requesting mirror states, so mirrors share
// an index only when their lists are byte for byte the same.
func (a *Adapter) primaryIndex(ctx context.Context, f distro.DecodingFetcher, scope, root string,
	md repomd) (*index, error) {
	e, ok := md.byName[md.primary]
	listPath := root + repodataDir + md.primary
	// The name comes from the upstream; it must pass the same check as a path a client sends.
	if md.primary == "" || !ok || distro.CheckPath(listPath) != nil {
		return nil, &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable,
			Msg: "the upstream repomd.xml names no usable package list", Err: errNoPrimary}
	}
	enc, known := distro.EncodingOf(md.primary)
	sumOf := e.OpenChecksum
	if enc == distro.Plain {
		sumOf = e.Checksum
	}
	alg, sum, okSum := sumOf.hash()
	if !known || !okSum {
		return nil, ecosystem.Errorf(ecosystem.CodeFormatUnsupported,
			"the package list of this repository is in a form mirror cannot check: %s", md.primary)
	}
	key := alg + ":" + sum
	idx, err := a.indexes.Get(ctx, scope, key, func(ctx context.Context) (*index, int64, error) {
		body, err := f.GetDecoded(ctx, distro.Source(listPath), enc, maxPrimaryBytes)
		if err != nil {
			return nil, 0, err
		}
		defer body.Close()
		idx, err := a.parsePrimary(body, alg, sum)
		if err != nil {
			return nil, 0, listError(err)
		}
		return idx, idx.weight(), nil
	})
	if err == nil {
		a.recent.add(scope+root, key)
	}
	return idx, err
}

// listError keeps an error that has a code and gives any other one the code upstream-unavailable.
func listError(err error) error {
	var ee *ecosystem.Error
	if errors.As(err, &ee) {
		return err
	}
	return &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable,
		Msg: "the package list of the upstream cannot be read", Err: err}
}

// unlisted returns the version of a file that no verified list names: no hash, so the core blocks it with
// hash-missing. The name and version are fixed: the path comes from the client, and nothing the client wrote
// becomes a package name or a version.
func unlisted(path string) ecosystem.Metadata {
	return oneFile(RepodataPackage, "0", ecosystem.File{Path: path, Source: distro.Source(path)})
}
