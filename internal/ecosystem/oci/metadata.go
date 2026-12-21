// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// headerDigest is the header that names the digest of a manifest or blob (the specification, "Pulling manifests").
const headerDigest = "Docker-Content-Digest"

// The limits of the documents this adapter reads. Starting values: a tag list of 10,000 tags of 128 characters is
// below 2 MiB, and a referrers index holds descriptors of about 300 bytes each.
const (
	maxTagList   = 4 << 20
	maxReferrers = 4 << 20
)

// Metadata answers a request. A manifest or a blob by digest needs no upstream document: the digest is its hash.
// A manifest by tag asks the upstream for the digest of the tag; the tag list and the referrers are read and passed
// through unchanged.
func (a *Adapter) Metadata(ctx context.Context, f ecosystem.Fetcher, req ecosystem.Request) (ecosystem.Metadata,
	error) {
	t, err := parsePath(req.Path)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	switch {
	case req.Kind == ecosystem.KindFile:
		return digestMetadata(t), nil
	case t.end == endTags:
		return tagList(ctx, f, t, req.Query)
	case t.end == endReferrers:
		return referrers(ctx, f, t)
	}
	digest, err := tagDigest(ctx, f, t)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	byDigest := target{repo: t.repo, end: endManifests, ref: digest}
	md := digestMetadata(byDigest)
	md.Versions[0].Version = t.ref
	return md, nil
}

// source is the path of t at the upstream, relative to its URL.
func source(t target) string { return "v2/" + t.path() }

// digestMetadata is the metadata of a manifest or a blob by digest: one version, the digest, with one file whose
// hash is the digest.
func digestMetadata(t target) ecosystem.Metadata {
	hexDigest := strings.TrimPrefix(t.ref, digestPrefix)
	return ecosystem.Metadata{Versions: []ecosystem.Version{{Package: t.repo, Version: t.ref,
		Files: []ecosystem.File{{Path: t.path(), Source: source(t),
			Hashes: []ecosystem.Hash{{Algorithm: HashSHA256, Value: hexDigest}}}}}}}
}

// tagDigest asks the upstream for the digest that tag t points to: with HEAD when the core can, because Docker Hub
// counts a GET of a manifest as a pull and a HEAD not (https://docs.docker.com/docker-hub/usage/pulls/); else with
// GET, whose body it hashes. A HEAD answer without one sha256 digest, or with a Content-Type that is no served
// manifest type, is refused: the specification has HEAD send the headers of GET, so a registry that does not is
// not trusted for this tag.
func tagDigest(ctx context.Context, f ecosystem.Fetcher, t target) (string, error) {
	if h, ok := f.(ecosystem.HeadFetcher); ok {
		header, err := h.Head(ctx, source(t), ManifestAccept)
		if err != nil {
			return "", err
		}
		values := header.Values(headerDigest)
		if len(values) != 1 || !isDigest(values[0]) {
			return "", ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream named no sha256 digest "+
				"for the tag")
		}
		ct, _, _ := strings.Cut(header.Get("Content-Type"), ";")
		if !slices.Contains(mediaTypes, strings.TrimSpace(ct)) {
			return "", ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream named no manifest type "+
				"that mirror serves for the tag")
		}
		return values[0], nil
	}
	body, err := read(ctx, f, source(t), ManifestAccept, ecosystem.MaxManifestSize, "the manifest")
	if err != nil {
		return "", err
	}
	if _, err := mediaType(body); err != nil {
		return "", ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream sent a manifest of a type "+
			"mirror does not serve")
	}
	sum := sha256.Sum256(body)
	return digestPrefix + hex.EncodeToString(sum[:]), nil
}

// tagList reads a page of the tag list and checks that it is one. It names no version: the list goes out unchanged,
// and a tag is decided when it is pulled. The next page the upstream names goes to the client as a query of the
// path of mirror.
func tagList(ctx context.Context, f ecosystem.Fetcher, t target, query string) (ecosystem.Metadata, error) {
	src := source(t)
	if query != "" {
		src += "?" + query
	}
	var rc io.ReadCloser
	var link string
	var err error
	if lf, ok := f.(ecosystem.LinkFetcher); ok {
		rc, link, err = lf.GetLink(ctx, src, "application/json")
	} else {
		rc, err = f.Get(ctx, src, "application/json")
	}
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	defer rc.Close()
	raw, err := ecosystem.ReadAll(rc, maxTagList, "the tag list")
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	var list struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return ecosystem.Metadata{}, ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream sent a tag "+
			"list that is not valid JSON")
	}
	return ecosystem.Metadata{Raw: raw, Next: nextPage(link, t)}, nil
}

// referrers reads the referrers of a digest. The core sends them as an OCI image index, so a body that is not one
// is refused.
func referrers(ctx context.Context, f ecosystem.Fetcher, t target) (ecosystem.Metadata, error) {
	raw, err := read(ctx, f, source(t), MediaOCIIndex, maxReferrers, "the referrers")
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	if h, err := headOf(raw); err != nil || h.schemaVersion != 2 || h.mediaType != MediaOCIIndex {
		return ecosystem.Metadata{}, ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream sent "+
			"referrers that are no OCI image index")
	}
	return ecosystem.Metadata{Raw: raw}, nil
}

// read fetches one document within limit.
func read(ctx context.Context, f ecosystem.Fetcher, src, accept string, limit int64, what string) ([]byte, error) {
	rc, err := f.Get(ctx, src, accept)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return ecosystem.ReadAll(rc, limit, what)
}
