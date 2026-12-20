// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// maxServiceBytes bounds the upstream service index. nuget.org sent 9431 bytes on 2026-12-18. Starting value.
const maxServiceBytes = 1 << 20

// maxParallel bounds the registration pages read at once for one request. Starting value.
const maxParallel = 8

// mediaJSON is the Accept header toward the upstream. Every document of the API is JSON.
const mediaJSON = "application/json"

// gzipMagic starts a gzip stream (RFC 1952, section 2.3.1). nuget.org sends the registration of
// RegistrationsBaseUrl/3.6.0 with Content-Encoding gzip even when the request has no Accept-Encoding (tested with
// curl on 2026-12-18); the core decodes it, and a document that still starts so was not decoded.
var gzipMagic = []byte{0x1f, 0x8b}

var errCompressed = errors.New("the document is a gzip stream: the core did not decode its Content-Encoding")

// Metadata reads the registration of the package of req and the facts of its versions. The version list and the
// package metadata get every usable version, with its publish time, and Raw holds the registration index with
// every page inline. A .nupkg request gets its version only, with the file, its source, and its hash from the
// catalog leaf. The service index of mirror asks no upstream.
func (a *Adapter) Metadata(ctx context.Context, f ecosystem.Fetcher,
	req ecosystem.Request) (ecosystem.Metadata, error) {
	t, err := a.reparse(req)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	if t.ep == epService {
		return ecosystem.Metadata{}, nil
	}
	pages, err := a.fetchIndex(ctx, f, t.id)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	if t.ep == epPackage {
		return a.packageMetadata(ctx, f, t, pages)
	}
	if pages, err = a.fetchPages(ctx, f, t.id, pages); err != nil {
		return ecosystem.Metadata{}, err
	}
	ls, err := a.readLeaves(pages, t.id)
	if err != nil {
		return ecosystem.Metadata{}, invalid(err, t.id)
	}
	switch {
	case len(ls.list) == 0 && ls.listed == 0:
		return ecosystem.Metadata{}, notFound("the upstream has no version of package %s", t.id)
	case len(ls.list) == 0:
		return ecosystem.Metadata{}, invalid(errors.New("no version is usable"), t.id)
	}
	versions := make([]ecosystem.Version, len(ls.list))
	for i, l := range ls.list {
		versions[i] = ecosystem.Version{Package: t.id, Version: l.key, Published: l.published}
	}
	return ecosystem.Metadata{Raw: inlineIndex(pages), Versions: versions}, nil
}

// packageMetadata reads the version of a .nupkg request. It reads every page, as a list of the versions does:
// bounds are upstream input, and a page whose bounds lie could hide a second leaf of the version, which
// readLeaves only finds when it reads them all. Then it reads the catalog leaf of the version for its hash. The publish time is the later one of the
// registration and the catalog leaf, and zero when either has none, so a lag between the two never makes a version
// older than the upstream says.
func (a *Adapter) packageMetadata(ctx context.Context, f ecosystem.Fetcher, t target,
	pages []page) (ecosystem.Metadata, error) {
	pages, err := a.fetchPages(ctx, f, t.id, pages)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	ls, err := a.readLeaves(pages, t.id)
	if err != nil {
		return ecosystem.Metadata{}, invalid(err, t.id)
	}
	i := slices.IndexFunc(ls.list, func(l leaf) bool { return l.key == t.version })
	switch {
	case i < 0 && ls.rejected[t.version]:
		return ecosystem.Metadata{}, invalid(errors.New("the leaf of the version is not usable"), t.id)
	case i < 0:
		return ecosystem.Metadata{}, notFound("the upstream has no version %s of package %s", t.version, t.id)
	}
	l := ls.list[i]
	file := ecosystem.File{Path: t.path(), Source: l.content}
	published := l.published
	if l.catalog != "" {
		facts, err := a.fetchCatalog(ctx, f, t, l.catalog)
		if err != nil {
			return ecosystem.Metadata{}, err
		}
		if facts != nil {
			published = later(published, facts.published)
			if facts.hash != "" {
				file.Hashes = []ecosystem.Hash{{Algorithm: HashSHA512, Value: facts.hash}}
			}
		}
	}
	v := ecosystem.Version{Package: t.id, Version: t.version, Published: published, Files: []ecosystem.File{file}}
	return ecosystem.Metadata{Raw: inlineIndex(pages), Versions: []ecosystem.Version{v}}, nil
}

// later returns the later time, and zero when either is zero.
func later(a, b time.Time) time.Time {
	if a.IsZero() || b.IsZero() {
		return time.Time{}
	}
	if b.After(a) {
		return b
	}
	return a
}

// mayHold reports whether page p can hold the version key: its bounds include it, or a bound is not a version, so
// the page states no bounds that mirror can check.
func mayHold(p page, key string) bool {
	if p.lower == "" || p.upper == "" {
		return true
	}
	return compareKeys(p.lower, key) <= 0 && compareKeys(key, p.upper) <= 0
}

// fetchIndex reads the upstream service index, then the registration index of the package id.
func (a *Adapter) fetchIndex(ctx context.Context, f ecosystem.Fetcher, id string) ([]page, error) {
	raw, err := fetch(ctx, f, serviceIndex, maxServiceBytes, "the upstream service index")
	if errors.Is(err, ecosystem.ErrNotFound) {
		return nil, upstreamErr(err, "the upstream has no service index at index.json")
	}
	if err != nil {
		return nil, err
	}
	reg, err := parseService(raw)
	if err != nil {
		return nil, upstreamErr(err, "the upstream sent a service index that mirror cannot use")
	}
	raw, err = fetch(ctx, f, reg+id+"/"+indexName, maxDocBytes, "the upstream registration of package "+id)
	if errors.Is(err, ecosystem.ErrNotFound) {
		e := ecosystem.Errorf(ecosystem.CodeNotFound, "the upstream has no package %s", id)
		e.Err = err
		return nil, e
	}
	if err != nil {
		return nil, err
	}
	pages, err := a.parseIndex(raw)
	if err != nil {
		return nil, invalid(err, id)
	}
	return pages, nil
}

// fetchPages reads the pages that are not inline, at most maxParallel at once. Together they may hold
// maxTotalBytes.
func (a *Adapter) fetchPages(ctx context.Context, f ecosystem.Fetcher, id string, pages []page) ([]page, error) {
	out := slices.Clone(pages)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		total    int
		firstErr error
	)
	sem := make(chan struct{}, maxParallel)
	for i, p := range pages {
		if p.leaves != nil {
			continue
		}
		sem <- struct{}{}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			leaves, n, err := a.fetchPage(ctx, f, id, p.url)
			mu.Lock()
			defer mu.Unlock()
			total += n
			if err == nil && total > maxTotalBytes {
				err = ecosystem.Errorf(ecosystem.CodeSizeLimit,
					"the upstream registration of package %s is larger than %d bytes", id, maxTotalBytes)
			}
			if err != nil && firstErr == nil {
				firstErr = err
				cancel()
			}
			out[i].leaves = leaves
		}()
	}
	wg.Wait()
	if firstErr == nil {
		firstErr = ctx.Err()
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// fetchPage reads one registration page document and returns its leaves and its size.
func (a *Adapter) fetchPage(ctx context.Context, f ecosystem.Fetcher, id, url string) ([]json.RawMessage, int, error) {
	raw, err := fetch(ctx, f, url, maxDocBytes, "a registration page of package "+id)
	if errors.Is(err, ecosystem.ErrNotFound) {
		return nil, 0, upstreamErr(err, "the upstream registration of package "+id+" names a page that is missing")
	}
	if err != nil {
		return nil, 0, err
	}
	p, err := a.readPage(raw, true)
	if err != nil {
		return nil, 0, invalid(err, id)
	}
	return p.leaves, len(raw), nil
}

// fetchCatalog reads the catalog leaf of the version of t. It returns nil when the upstream has no such leaf: the
// version then has no hash, and the core blocks it with hash-missing.
func (a *Adapter) fetchCatalog(ctx context.Context, f ecosystem.Fetcher, t target,
	url string) (*catalogFacts, error) {
	raw, err := fetch(ctx, f, url, maxCatalogBytes, "the catalog leaf of package "+t.id+" "+t.version)
	if errors.Is(err, ecosystem.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	facts, err := a.readCatalog(raw, t.id, t.version)
	if err != nil {
		return nil, invalid(err, t.id)
	}
	return &facts, nil
}

// fetch reads one upstream document up to limit bytes. what names it in the message of a size-limit error.
func fetch(ctx context.Context, f ecosystem.Fetcher, source string, limit int64, what string) ([]byte, error) {
	rc, err := f.Get(ctx, source, mediaJSON)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	raw, err := ecosystem.ReadAll(rc, limit, what)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(raw, gzipMagic) {
		return nil, upstreamErr(errCompressed, what+" is compressed, and mirror cannot read it")
	}
	return raw, nil
}

// invalid reports a document of package id that mirror cannot read. Too many pages or versions is a size limit.
// The text of the document stays out of the message.
func invalid(cause error, id string) error {
	if errors.Is(cause, errTooMany) {
		return ecosystem.Errorf(ecosystem.CodeSizeLimit,
			"the upstream registration of package %s lists more than %d pages or %d versions", id, maxPages,
			maxLeaves)
	}
	return upstreamErr(cause, "the upstream sent an invalid document for package "+id)
}

func upstreamErr(cause error, msg string) error {
	return &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable, Msg: msg, Err: cause}
}
