// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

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
		return referrers(ctx, f, t, req.Query)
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
// hash is the digest. A manifest is fetched with the served media types in Accept, because a registry may refuse
// an image index by digest without its media type there.
func digestMetadata(t target) ecosystem.Metadata {
	file := ecosystem.File{Path: t.path(), Source: source(t),
		Hashes: []ecosystem.Hash{{Algorithm: HashSHA256, Value: strings.TrimPrefix(t.ref, digestPrefix)}}}
	if t.end == endManifests {
		file.Accept = ManifestAccept
	}
	return ecosystem.Metadata{Versions: []ecosystem.Version{{Package: t.repo, Version: t.ref,
		Files: []ecosystem.File{file}}}}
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
		if !isDigest(header.Digest) {
			return "", ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream named no sha256 digest "+
				"for the tag")
		}
		ct, _, _ := strings.Cut(header.ContentType, ";")
		if !slices.Contains(mediaTypes, strings.TrimSpace(ct)) {
			return "", ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream named no manifest type "+
				"that mirror serves for the tag")
		}
		return header.Digest, nil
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
	raw, link, err := readPage(ctx, f, t, query, tagListPage)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	raw, ok := checkTagList(raw, t.repo)
	if !ok {
		return ecosystem.Metadata{}, ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream sent a tag "+
			"list that is not one of this repository")
	}
	return ecosystem.Metadata{Raw: raw, Next: nextPage(link, t)}, nil
}

// checkTagList checks that raw is the tag list of repo: one JSON object with name and tags, each once and in its
// own spelling, the name of repo, and a list of tags that are all valid (OCI distribution specification, "Listing
// Tags"). A client reads the list, so a second spelling of a key could show it other tags than mirror checked. A
// registry may send "tags": null for a repository without tags; the client then gets an empty list, which every
// client reads. It returns the list to send.
func checkTagList(raw []byte, repo string) ([]byte, bool) {
	if !singleKeys(raw, "name", "tags") {
		return nil, false
	}
	var list struct {
		Name *string         `json:"name"`
		Tags json.RawMessage `json:"tags"`
	}
	if json.Unmarshal(raw, &list) != nil || list.Name == nil || *list.Name != repo || len(list.Tags) == 0 {
		return nil, false
	}
	if string(list.Tags) == "null" {
		empty, err := json.Marshal(struct {
			Name string   `json:"name"`
			Tags []string `json:"tags"`
		}{repo, []string{}})
		return empty, err == nil
	}
	var tags []string
	if json.Unmarshal(list.Tags, &tags) != nil {
		return nil, false
	}
	for _, tag := range tags {
		if !tagPattern.MatchString(tag) {
			return nil, false
		}
	}
	return raw, true
}

// referrers reads a page of the referrers of a digest. The core sends them as an OCI image index, so a body that is
// not one is refused. The next page the upstream names goes to the client like the one of a tag list.
func referrers(ctx context.Context, f ecosystem.Fetcher, t target, query string) (ecosystem.Metadata, error) {
	raw, link, err := readPage(ctx, f, t, query, referrersPage)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	if h, err := headOf(raw); err != nil || h.schemaVersion != 2 || h.mediaType != MediaOCIIndex {
		return ecosystem.Metadata{}, ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream sent "+
			"referrers that are no OCI image index")
	}
	return ecosystem.Metadata{Raw: raw, Next: nextPage(link, t)}, nil
}

// pageKind is what a route that pages asks for and reads: its Accept header, its size limit, and its name in an
// error.
type pageKind struct {
	accept string
	limit  int64
	what   string
}

var (
	tagListPage   = pageKind{"application/json", maxTagList, "the tag list"}
	referrersPage = pageKind{MediaOCIIndex, maxReferrers, "the referrers"}
)

// readPage fetches one page of t with the checked query and returns it with the Link header of the answer, which is
// empty when the fetcher cannot read headers.
func readPage(ctx context.Context, f ecosystem.Fetcher, t target, query string, k pageKind) ([]byte, string, error) {
	src := source(t)
	if query != "" {
		src += "?" + query
	}
	lf, ok := f.(ecosystem.LinkFetcher)
	if !ok {
		raw, err := read(ctx, f, src, k.accept, k.limit, k.what)
		return raw, "", err
	}
	rc, link, err := lf.GetLink(ctx, src, k.accept)
	if err != nil {
		return nil, "", err
	}
	defer rc.Close()
	raw, err := ecosystem.ReadAll(rc, k.limit, k.what)
	return raw, link, err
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
