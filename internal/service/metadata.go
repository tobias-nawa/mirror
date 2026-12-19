// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"errors"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/repoapi"
)

const msgFacts = "mirror cannot read the hash records or publish times it needs to decide; retry later, or tell " +
	"the operator"

// fetcher returns the fetcher of the mirror of r.
func (r *request) fetcher() fetcher {
	return fetcher{base: r.m.upstream, doer: r.m.doer}
}

// fetchMetadata asks the adapter for the metadata of the request, within the metadata time limit.
func (r *request) fetchMetadata(ctx context.Context) (ecosystem.Metadata, repoapi.Answer, bool) {
	mctx, cancel := context.WithTimeout(ctx, r.c.lim.MetadataTimeout)
	defer cancel()
	md, err := r.a.Metadata(mctx, r.fetcher(), r.req)
	if err != nil {
		r.c.logger.Info("the metadata cannot be read", "mirror", r.m.name, "package", r.req.Package, "error", err)
		return ecosystem.Metadata{}, refuseError(r.req, err, ecosystem.CodeUpstreamUnavailable), false
	}
	return md, repoapi.Answer{}, true
}

// metadata answers a metadata request: steps 5 to 7 of "One package request" for every version, then Render
// without the blocked versions and files.
func (r *request) metadata(ctx context.Context) repoapi.Answer {
	md, ans, ok := r.fetchMetadata(ctx)
	if !ok {
		return ans
	}
	facts, err := r.gather(ctx, md.Versions)
	if err != nil {
		r.c.logger.Error("the facts of a decision cannot be read", "mirror", r.m.name, "error", err)
		return refuse(r.req, codePolicyUnavailable, msgFacts)
	}
	hidden, blocks := r.decideAll(facts)
	if !r.a.Rewrites() {
		// Signed metadata goes out unchanged, so its signature stays valid; a block acts on the file request.
		return serveBytes(md.Raw, r.req)
	}
	var buf bytes.Buffer
	err = r.a.Render(&buf, r.req, md, hidden, r.m.base)
	switch {
	case errors.Is(err, ecosystem.ErrHidden):
		return r.blockNewest(ctx, blocks)
	case err != nil:
		r.c.logger.Error("the metadata cannot be rendered", "mirror", r.m.name, "package", r.req.Package,
			"error", err)
		return refuseError(r.req, err, ecosystem.CodeUpstreamUnavailable)
	}
	return serveBytes(buf.Bytes(), r.req)
}
