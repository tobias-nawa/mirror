// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package oci is the adapter for container images. It speaks the pull side of the OCI distribution specification
// (https://github.com/opencontainers/distribution-spec/blob/main/spec.md) toward the client and the upstream
// registry (docs/concepts/14-oci-images.md).
//
// Requests it answers, after /v2/<mirror>/: "<repository>/manifests/<tag or digest>", "<repository>/blobs/<digest>",
// "<repository>/tags/list", and "<repository>/referrers/<digest>". A manifest by tag, the tag list, and the
// referrers are metadata; a manifest or a blob by digest is a file whose digest is its hash. Every other path is
// refused without asking the upstream.
//
// A source that this adapter gives to a Fetcher is relative to the upstream URL: "v2/<repository>/...".
package oci

import (
	"errors"
	"io"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Type is the package type name. Its mirrors are reached under /v2/ (decision 0079).
const Type = "oci"

// HashSHA256 is the only algorithm this adapter puts into ecosystem.File.Hashes: the hex part of a sha256 digest. A
// digest names its content, so the digest of the request is the stated hash.
const HashSHA256 = "sha256"

// The forms of ecosystem.Request.Form, which the core sends as the Content-Type. A manifest has
// ecosystem.FormManifest instead: its media type is in its bytes, and the core asks MediaType for it.
const (
	formBlob      = "application/octet-stream"
	formTags      = "application/json"
	formReferrers = MediaOCIIndex
)

// Adapter is the OCI adapter. It holds no state and is safe for concurrent use.
type Adapter struct{}

var (
	_ ecosystem.Adapter       = (*Adapter)(nil)
	_ ecosystem.FileHoster    = (*Adapter)(nil)
	_ ecosystem.TokenRealmer  = (*Adapter)(nil)
	_ ecosystem.ManifestTyper = (*Adapter)(nil)
	_ ecosystem.Tagger        = (*Adapter)(nil)
)

// New returns the adapter.
func New() *Adapter { return &Adapter{} }

// Type returns "oci".
func (a *Adapter) Type() string { return Type }

// Rewrites is false: a manifest is addressed by its digest, so a changed byte would change what the client checks.
func (a *Adapter) Rewrites() bool { return false }

// errNoRender is the error of Render, which the core never calls for an adapter that does not rewrite.
var errNoRender = errors.New("oci: the adapter serves the upstream documents unchanged and renders none")

// Render is never called, because Rewrites is false.
func (a *Adapter) Render(io.Writer, ecosystem.Request, ecosystem.Metadata, map[string]bool, string) error {
	return errNoRender
}

// dockerHub is the registry host of Docker Hub.
const dockerHub = "registry-1.docker.io"

// FileHosts names the host to which Docker Hub redirects a blob: production.cloudfront.docker.com, the host for
// "Docker Pull/Push" next to registry-1.docker.io in https://docs.docker.com/desktop/setup/allow-list/, read on
// 2026-12-21. Any other registry redirects to hosts mirror does not know; the operator names them in
// upstream_file_hosts.
func (a *Adapter) FileHosts(host string) []string {
	if host == dockerHub {
		return []string{"production.cloudfront.docker.com"}
	}
	return nil
}

// TokenRealms names the token server of Docker Hub, auth.docker.io, the host for "Authentication" in the same
// allowlist and the realm of the example in https://distribution.github.io/distribution/spec/auth/token/. The token
// server of any other registry is named by the operator (decision 0079).
func (a *Adapter) TokenRealms(host string) []string {
	if host == dockerHub {
		return []string{"auth.docker.io"}
	}
	return nil
}

// ByDigest returns the request of the manifest with digest in the repository of req, the request of a tag. The
// core asks for it when the tag serves another digest than the upstream names now (decision 0081).
func (a *Adapter) ByDigest(req ecosystem.Request, digest string) (ecosystem.Request, error) {
	if !isDigest(digest) {
		return ecosystem.Request{}, ecosystem.Errorf(ecosystem.CodeNotFound, "the digest is not sha256 and 64 "+
			"lower-case hex digits")
	}
	out, err := a.Parse("GET", req.Package+"/"+endManifests+"/"+digest, "")
	out.AnonymousPull, out.Private = req.AnonymousPull, req.Private
	return out, err
}
