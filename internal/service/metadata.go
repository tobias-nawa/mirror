// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

const msgFacts = "mirror cannot read the hash records or publish times it needs to decide; retry later, or tell " +
	"the operator"

// fetcher returns the fetcher of the mirror of r.
func (r *request) fetcher() fetcher {
	return fetcher{base: r.m.upstream, doer: r.m.doer}
}

// fetchMetadata asks the adapter for the metadata of the request, within the metadata time limit.
func (r *request) fetchMetadata(ctx context.Context) (ecosystem.Metadata, ecosystem.Answer, bool) {
	mctx, cancel := context.WithTimeout(ctx, r.c.lim.MetadataTimeout)
	defer cancel()
	md, err := r.a.Metadata(mctx, r.fetcher(), r.req)
	if err != nil {
		if !r.logUpstreamRefusal(err) {
			r.c.logger.Info("the metadata cannot be read", "mirror", r.m.name, "package", logText(r.req.Package),
				"error", logErr(err))
		}
		return ecosystem.Metadata{}, refuseError(r.req, err, ecosystem.CodeUpstreamUnavailable), false
	}
	return md, ecosystem.Answer{}, true
}

// metadata answers a metadata request: steps 5 to 7 of "One package request" for every version, then Render
// without the blocked versions and files.
func (r *request) metadata(ctx context.Context) ecosystem.Answer {
	md, ans, ok := r.fetchMetadata(ctx)
	if !ok {
		return ans
	}
	if r.req.Form == ecosystem.FormManifest {
		return r.tag(ctx, md)
	}
	facts, err := r.gather(ctx, md.Versions)
	if err != nil {
		return r.factsFailed(err)
	}
	hidden, blocks := r.decideAll(facts)
	if !r.a.Rewrites() {
		// Signed metadata goes out unchanged, so its signature stays valid; a block acts on the file request.
		ans := serveBytes(md.Raw, r.req)
		ans.Next = md.Next
		return ans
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

// codeTagMoved is the alert of a moved OCI tag (decision 0081), which the audit log entry carries as its code.
const codeTagMoved = "tag-moved"

// tagNoteWindow is how long a move of a tag back and forth between the digest it serves and the same moved digest
// writes no second entry tag-moved: the wait still starts again, but an upstream whose replicas disagree would
// otherwise write an entry on every other pull. Starting value: one entry a day per digest.
const tagNoteWindow = 24 * time.Hour

// msgTagDigest names no value of the upstream, which may be the cause.
const msgTagDigest = "mirror cannot read the digest this tag points to; retry later, or tell the operator"

// tag answers the request of a tag: the policy decides the tag as a version, then the digest the tag serves is
// chosen (docs/concepts/14-oci-images.md, "When a tag moves"), and the manifest of that digest is served as a file.
func (r *request) tag(ctx context.Context, md ecosystem.Metadata) ecosystem.Answer {
	tg, isTagger := r.a.(ecosystem.Tagger)
	upstream, found := taggedDigest(md)
	var err error
	if isTagger && found {
		// The digest goes into the database only in the form ByDigest takes.
		_, err = tg.ByDigest(r.req, upstream)
	}
	if !isTagger || !found || err != nil {
		r.c.logger.Error("the adapter names no digest for a tag", "mirror", r.m.name)
		return refuse(r.req, ecosystem.CodeUpstreamUnavailable, msgTagDigest)
	}
	v := md.Versions[0]
	vf := versionFacts{v: ecosystem.Version{Package: v.Package, Version: v.Version},
		feed: r.lookupFeed(ctx, v.Package, v.Version)}
	if d := r.decide(&vf, nil); d.Action != policy.ActionServe {
		return r.blocked(ctx, vf.subject(nil), d)
	}
	served, err := r.tagDigest(ctx, v.Package, v.Version, upstream)
	if err != nil {
		r.c.logger.Error("the digest of a tag cannot be read or stored", "mirror", r.m.name, "error", logErr(err))
		return refuse(r.req, codePolicyUnavailable, msgFacts)
	}
	byDigest, err := tg.ByDigest(r.req, served)
	if err != nil {
		r.c.logger.Error("the stored digest of a tag is not valid", "mirror", r.m.name)
		return refuse(r.req, codePolicyUnavailable, msgFacts)
	}
	r.req, r.viaTag = byDigest, v.Version
	return r.file(ctx)
}

// taggedDigest returns the digest the metadata of a tag names: one version with one file and its sha256 hash.
func taggedDigest(md ecosystem.Metadata) (string, bool) {
	if len(md.Versions) != 1 || len(md.Versions[0].Files) != 1 {
		return "", false
	}
	for _, h := range md.Versions[0].Files[0].Hashes {
		if h.Algorithm == algSHA256 {
			return algSHA256 + ":" + h.Value, true
		}
	}
	return "", false
}

// tagDigest returns the digest that tag of repo serves when the upstream names upstream. A tag seen for the first
// time serves upstream; a moved tag serves its recorded digest until the new one has been seen for the cooldown, or
// an exemption on the new digest accepts it (decision 0081). Only a change opens a write: a tag that waits for its
// cooldown is answered from the read.
func (r *request) tagDigest(ctx context.Context, repo, tag, upstream string) (string, error) {
	cur, err := r.c.st.TagDigest(ctx, r.m.name, repo, tag)
	switch {
	case err == nil && cur.Moved == "" && upstream == cur.Served:
		return upstream, nil
	case err == nil && cur.Moved != "" && upstream == cur.Moved:
		if _, accepted := r.moveAccepted(cur); !accepted {
			return cur.Served, nil
		}
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return "", err
	}
	var served string
	var changes []alerts.Change
	err = r.c.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		var err error
		served, changes, err = r.moveTag(ctx, a, store.TagDigest{Mirror: r.m.name, Repository: repo, Tag: tag},
			upstream)
		return err
	})
	if err != nil {
		return "", err
	}
	if r.c.alerts != nil {
		r.c.alerts.Log(changes...)
	}
	return served, nil
}

// moveTag applies the digest the upstream names to the stored digest of the tag key, in the transaction a. Another
// request may have written between the read of tagDigest and this one, so it reads again.
func (r *request) moveTag(ctx context.Context, a *store.Agreed, key store.TagDigest,
	upstream string) (string, []alerts.Change, error) {
	cur, err := a.TagDigest(ctx, key.Mirror, key.Repository, key.Tag)
	switch {
	case errors.Is(err, store.ErrNotFound):
		key.Served, key.FirstSeen = upstream, r.now
		return upstream, nil, a.PutTagDigest(ctx, key)
	case err != nil:
		return "", nil, err
	}
	next := cur
	var changes []alerts.Change
	switch upstream {
	case cur.Served:
		// The tag moved back: nothing waits any more.
		next.Moved, next.MovedSeen = "", time.Time{}
	case cur.Moved:
		// A known move: its first sight stays.
	default:
		next.Moved, next.MovedSeen = upstream, r.now
		if upstream != cur.Noted || !r.now.Before(cur.NotedAt.Add(tagNoteWindow)) {
			c, err := r.recordMove(ctx, a, cur, upstream, codeTagMoved)
			if err != nil {
				return "", nil, err
			}
			changes = append(changes, c)
			next.Noted, next.NotedAt = upstream, r.now
		}
	}
	if code, accepted := r.moveAccepted(next); accepted {
		if _, err := r.recordMove(ctx, a, next, next.Moved, string(code)); err != nil {
			return "", nil, err
		}
		next.Served, next.Moved, next.MovedSeen = next.Moved, "", time.Time{}
		next.Noted, next.NotedAt = "", time.Time{}
	}
	if next != cur {
		if err := a.PutTagDigest(ctx, next); err != nil {
			return "", nil, err
		}
	}
	return next.Served, changes, nil
}

// moveAccepted reports whether the moved digest of t is served now, with the reason: an exemption on that digest,
// dry run, which turns the wait off, or the cooldown, which has passed since its first sight. An exemption names
// the digest, never the tag, so it cannot accept a later move to other content.
func (r *request) moveAccepted(t store.TagDigest) (policy.Code, bool) {
	switch {
	case t.Moved == "":
		return "", false
	case r.pol.TagExempt(t.Repository, t.Moved, r.now):
		return policy.CodeExemption, true
	case r.pol.DryRunActive(r.now):
		return policy.CodeDryRun, true
	}
	return policy.CodeOK, !r.now.Before(t.MovedSeen.Add(r.pol.TagCooldown(t.Repository, r.now)))
}

// recordMove writes an audit log entry tag.move of the tag t with the digest it serves and the one the upstream
// names. The code tag-moved marks the first sight of a move and raises the alert tag-moved, whose subject names the
// mirror only, so the moves of one mirror fold into one alert. Any other code is the reason the moved digest is
// served from now on.
func (r *request) recordMove(ctx context.Context, a *store.Agreed, t store.TagDigest, upstream,
	code string) (alerts.Change, error) {
	if r.c.alerts == nil && code == codeTagMoved {
		r.c.logger.Warn("alert: an OCI tag points to another digest", "alert", codeTagMoved, "mirror", r.m.name)
	}
	entry, err := r.c.log.Append(ctx, a.AuditLog(), r.event(audit.TagMove, subject{pkg: t.Repository,
		version: t.Tag}, code, []audit.Note{
		{Name: "served", Value: t.Served},
		{Name: "upstream", Value: upstream},
	}))
	if err != nil || r.c.alerts == nil || code != codeTagMoved {
		return alerts.Change{}, err
	}
	return r.c.alerts.RaiseIn(ctx, a.AuditLog(), alerts.Event{Kind: codeTagMoved,
		Subject: alerts.Subject{Mirror: r.m.name, Type: r.m.typ}, Entry: &entry})
}
