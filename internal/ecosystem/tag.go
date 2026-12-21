// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package ecosystem

import (
	"context"
	"io"
)

// Tagger is an Adapter whose metadata requests of the form FormManifest name a tag: a name that points to one file
// by its digest and that the upstream can move to another (docs/concepts/14-oci-images.md, "When a tag moves").
// Metadata of such a request returns one version, the tag, with one file, the manifest the tag points to now, whose
// sha256 hash is its digest. The core then decides which digest the tag serves and asks ByDigest for its request.
type Tagger interface {
	// ByDigest returns the file request of the manifest with digest, "sha256:" and 64 lower-case hex digits, in the
	// repository of the tag request req. It returns an error for a digest of another form.
	ByDigest(req Request, digest string) (Request, error)
}

// Pager is an Adapter whose metadata can come in pages, as the tag list of an OCI repository does.
type Pager interface {
	// PageQuery checks rawQuery, the query of the URL of req, and returns what the upstream gets of it, rebuilt
	// from the checked values; empty when it gets nothing. An error refuses the request.
	PageQuery(req Request, rawQuery string) (string, error)
}

// LinkFetcher is a Fetcher that also returns the Link header of the answer (RFC 8288), through which an upstream
// names the next page of a document.
type LinkFetcher interface {
	Fetcher
	// GetLink is Get, and returns the Link header of a 200 answer too: empty when the answer has none, more than
	// one, or one longer than MaxHeadValue bytes.
	GetLink(ctx context.Context, source, accept string) (io.ReadCloser, string, error)
}
