// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package npm is the adapter for npm packages. It speaks the npm registry API
// (https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md) toward npm and toward the upstream registry.
//
// Requests it answers, after /npm/<mirror>/: the package document "<name>" or "@<scope>/<name>", in the full or
// the abbreviated form, and the tarball "<name>/-/<name>-<version>.tgz". Every other path, the search, audit, and
// publish endpoints included, is refused without asking the upstream.
//
// From the upstream it always reads the full document, because only that form has "time", the publish time of
// each version (https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md). It builds the
// abbreviated form itself.
//
// A source that this adapter gives to a Fetcher is a URL reference in its encoded form (RFC 3986): the package
// document is "<name>" or "@<scope>%2f<name>", relative to the upstream URL, and a tarball is the absolute URL in
// dist.tarball.
package npm

import (
	"errors"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Type is the package type name and the first path segment on the repository port.
const Type = "npm"

// HashSHA512 is the algorithm of the one hash this adapter puts into ecosystem.File.Hashes: the SHA-512 of the
// tarball, in lower-case hex, taken from the sha512 entry of dist.integrity. A tarball with only the SHA-1 of
// dist.shasum, or a sha1 integrity, has no hash: SHA-1 has known collisions (https://shattered.io).
const HashSHA512 = "sha512"

// The forms of a package document, in ecosystem.Request.Form: the media types the registry answers with, which the
// core sends as the Content-Type (https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md). A
// tarball request has no form.
const (
	FormFull        = "application/json"
	FormAbbreviated = "application/vnd.npm.install-v1+json"
)

// Adapter is the npm adapter. It has no state and is safe for concurrent use.
type Adapter struct{}

var _ ecosystem.Adapter = (*Adapter)(nil)

// New returns the adapter.
func New() *Adapter { return &Adapter{} }

// Type returns "npm".
func (a *Adapter) Type() string { return Type }

// Rewrites is true: the package document is not signed, and mirror removes versions and rewrites tarball URLs.
// The signatures in dist.signatures sign the name, version, and integrity of one version, which mirror keeps.
func (a *Adapter) Rewrites() bool { return true }

// Parse maps a request path to a request. npm installs with GET only; HEAD is the same request without a body.
// Publish, unpublish, and dist-tag changes use PUT and DELETE, which a mirror does not answer.
func (a *Adapter) Parse(method, path, accept string) (ecosystem.Request, error) {
	if method != "GET" && method != "HEAD" {
		return ecosystem.Request{}, ecosystem.Errorf(ecosystem.CodeNotFound,
			"an npm mirror answers GET and HEAD only")
	}
	t, err := parsePath(path)
	if err != nil {
		return ecosystem.Request{}, err
	}
	if t.version != "" {
		return ecosystem.Request{Kind: ecosystem.KindFile, Package: t.name, Version: t.version, Path: path}, nil
	}
	return ecosystem.Request{Kind: ecosystem.KindMetadata, Package: t.name, Path: path, Form: formOf(accept)}, nil
}

// reparse parses the path of a request that Parse returned. The adapter trusts no other field of it.
func reparse(req ecosystem.Request) (target, error) {
	t, err := parsePath(req.Path)
	if err != nil {
		return target{}, err
	}
	if t.name != req.Package || t.version != req.Version {
		return target{}, errors.New("npm: the request does not match its path")
	}
	return t, nil
}

func notFound(format string, args ...any) error {
	return ecosystem.Errorf(ecosystem.CodeNotFound, format, args...)
}
