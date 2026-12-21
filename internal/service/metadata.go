// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"errors"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// alertIndexFull is the alert of a package list that does not fit in types.<type>.max_listed_packages.
const alertIndexFull = "index-full"

const msgFacts = "mirror cannot read the hash records or publish times it needs to decide; retry later, or tell " +
	"the operator"

// fetcher returns the fetcher of the mirror of r.
func (r *request) fetcher() fetcher {
	return fetcher{base: r.m.upstream, doer: r.m.doer, timeout: r.c.lim.MetadataTimeout}
}

// fetchMetadata asks the adapter for the metadata of the request, within the metadata time limit.
func (r *request) fetchMetadata(ctx context.Context) (ecosystem.Metadata, ecosystem.Answer, bool) {
	mctx, cancel := context.WithTimeout(ctx, r.c.lim.MetadataTimeout)
	defer cancel()
	md, err := r.a.Metadata(mctx, r.fetcher(), r.req)
	if errors.Is(err, ecosystem.ErrIndexFull) {
		r.indexFull(ctx)
	}
	if err != nil {
		if !r.logUpstreamRefusal(err) {
			r.c.logger.Info("the metadata cannot be read", "mirror", r.m.name, "package", logText(r.req.Package),
				"error", logErr(err))
		}
		return ecosystem.Metadata{}, refuseError(r.req, err, ecosystem.CodeUpstreamUnavailable), false
	}
	return md, ecosystem.Answer{}, true
}

// indexFull raises index-full. The adapter returns ErrIndexFull once for each package list that did not fit, and
// refuses the requests that follow for a while without it, so this is not one alert write per request.
func (r *request) indexFull(ctx context.Context) {
	if r.c.alerts == nil {
		r.c.logger.Warn("alert: the package lists in memory reach types.<type>.max_listed_packages", "alert",
			alertIndexFull, "mirror", r.m.name, "type", r.m.typ)
		return
	}
	// Written apart from the request, like blob-damaged: the alert state keeps it until the database answers.
	_ = r.c.alerts.Raise(context.WithoutCancel(ctx), alerts.Event{Kind: alertIndexFull,
		Subject: alerts.Subject{Mirror: r.m.name, Type: r.m.typ}})
}

// metadata answers a metadata request: steps 5 to 7 of "One package request" for every version, then Render
// without the blocked versions and files.
func (r *request) metadata(ctx context.Context) ecosystem.Answer {
	md, ans, ok := r.fetchMetadata(ctx)
	if !ok {
		return ans
	}
	facts, err := r.gather(ctx, md.Versions)
	if err != nil {
		return r.factsFailed(err)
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
		r.c.logger.Error("the metadata cannot be rendered", "mirror", r.m.name, "package", logText(r.req.Package),
			"error", logErr(err))
		return refuseError(r.req, err, ecosystem.CodeUpstreamUnavailable)
	}
	return serveBytes(buf.Bytes(), r.req)
}
