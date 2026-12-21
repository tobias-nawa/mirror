// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// fileFacts are the facts of one file that a decision reads.
type fileFacts struct {
	f ecosystem.File
	// record is the hash record of the file, nil before its first download.
	record *store.HashRecord
	// published is the pinned publish time of the file where the package type gives one per file; zero otherwise.
	published time.Time
}

// versionFacts are the facts of one version.
type versionFacts struct {
	v ecosystem.Version
	// published is the pinned publish time of the version: the stored one, or the upstream one at first sight.
	published time.Time
	feed      policy.Feed
	// mismatch is true when the upstream states a hash that a hash record of the version contradicts. It blocks
	// every file of the version (docs/concepts/04-policy-model.md, check 4).
	mismatch bool
	files    []fileFacts
}

// errTooManyFacts is a document whose facts take more database reads than Limits.MaxFactReads.
var errTooManyFacts = errors.New("the metadata names more versions and files than one request reads")

// gather reads the facts of every version: it pins the publish times, reads the hash records, and asks the feed,
// within the metadata time limit. An error means a fact cannot be read; factsFailed answers it.
func (r *request) gather(ctx context.Context, versions []ecosystem.Version) ([]versionFacts, error) {
	reads := 0
	for _, v := range versions {
		// A publish time and a feed entry per version, and a publish time and a hash record per file.
		reads += 2 + 2*len(v.Files)
	}
	if reads > r.c.lim.MaxFactReads {
		return nil, errTooManyFacts
	}
	ctx, cancel := context.WithTimeout(ctx, r.c.lim.MetadataTimeout)
	defer cancel()
	facts := make([]versionFacts, len(versions))
	var pins []*pin
	for i, v := range versions {
		vf := &facts[i]
		vf.v = v
		pins = append(pins, r.newPin(r.publishKey(v, ""), v.Published, &vf.published))
		vf.files = make([]fileFacts, len(v.Files))
		for j, f := range v.Files {
			ff := &vf.files[j]
			ff.f = f
			if !f.Published.IsZero() || v.Published.IsZero() {
				pins = append(pins, r.newPin(r.publishKey(v, f.Path), f.Published, &ff.published))
			}
			rec, err := r.record(ctx, r.hashKey(v, f.Path))
			if err != nil {
				return nil, err
			}
			ff.record = rec
			vf.mismatch = vf.mismatch || rec != nil && differsFromRecord(f, *rec)
		}
		vf.feed = r.lookupFeed(ctx, v.Package, v.Version)
	}
	if err := r.pinAll(ctx, pins); err != nil {
		return nil, err
	}
	return facts, nil
}

// factsFailed answers a request whose facts cannot be read: size-limit for a document over the read limit, and
// policy-unavailable for any other error, so nothing is served without its facts.
func (r *request) factsFailed(err error) ecosystem.Answer {
	if errors.Is(err, errTooManyFacts) {
		return refuse(r.req, ecosystem.CodeSizeLimit, "the upstream metadata names more versions and files than "+
			"mirror checks in one request")
	}
	r.c.logger.Error("the facts of a decision cannot be read", "mirror", r.m.name, "error", logErr(err))
	return refuse(r.req, codePolicyUnavailable, msgFacts)
}

// record returns the hash record of key, or nil when the file was never downloaded.
func (r *request) record(ctx context.Context, key store.HashKey) (*store.HashRecord, error) {
	rec, err := r.c.st.HashRecord(ctx, key)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("read the hash record: %w", err)
	}
	return &rec, nil
}

// hashKey is the key of the hash record of a file: type-wide for a public mirror, and private to the mirror when its
// upstream needs credentials (docs/concepts/09-storage-and-cache.md, Scope of records).
func (r *request) hashKey(v ecosystem.Version, file string) store.HashKey {
	return store.HashKey{Mirror: r.m.recordScope(), Type: r.m.typ, Package: v.Package, Version: v.Version, File: file}
}

func (r *request) publishKey(v ecosystem.Version, file string) store.PublishKey {
	return store.PublishKey{Mirror: r.m.recordScope(), Type: r.m.typ, Package: v.Package, Version: v.Version,
		File: file}
}

// decide runs the policy for a version, or for one of its files when ff is not nil.
func (r *request) decide(vf *versionFacts, ff *fileFacts) policy.Decision {
	published := vf.published
	if ff != nil && !ff.published.IsZero() {
		published = ff.published
	}
	return policy.Decide(policy.Input{
		Now:          r.now,
		Confirmation: confirmation(),
		Policy:       r.pol,
		Feed:         vf.feed,
		Version: policy.Version{
			Package: vf.v.Package, Version: vf.v.Version, Published: published, PublishedKnown: !published.IsZero(),
			Hash: r.hashState(vf, ff), InstallScript: vf.v.InstallScript, ExternalSources: vf.v.ExternalSources,
		},
	})
}

// hashState is the input of check 4. A version list names no file: its hash is checked on the request for the
// file, which no client can skip, so the list treats it as first seen.
func (r *request) hashState(vf *versionFacts, ff *fileFacts) policy.HashState {
	switch {
	case vf.mismatch:
		return policy.HashMismatch
	case ff == nil:
		return policy.HashFirstSeen
	case len(knownHashes(ff.f.Hashes)) == 0 && !r.firstDownload(vf.v.Package):
		return policy.HashMissing
	case ff.record != nil:
		return policy.HashMatch
	}
	return policy.HashFirstSeen
}

// firstDownloadTypes are the package types whose first download decides the hash record when the upstream states
// no hash: a Go module under a private namespace or from an upstream with credentials is never looked up in the
// checksum database (decision 0042).
var firstDownloadTypes = map[string]bool{"go": true}

// firstDownload reports whether the first download of pkg decides its hash record. Check 1 passed already, so a
// name in a private namespace is in one this mirror is named for.
func (r *request) firstDownload(pkg string) bool {
	return firstDownloadTypes[r.m.typ] && (r.m.credentials || r.m.inPrivateNamespace(pkg))
}

// decision is a decision with what it is about, for the audit log and the message.
type decision struct {
	policy.Decision
	subject subject
}

// subject names what a decision is about.
type subject struct {
	pkg, version, file string
	published          time.Time
}

func (vf *versionFacts) subject(ff *fileFacts) subject {
	s := subject{pkg: vf.v.Package, version: vf.v.Version, published: vf.published}
	if ff != nil {
		s.file = ff.f.Path
		if !ff.published.IsZero() {
			s.published = ff.published
		}
	}
	return s
}

// decideAll decides every version and file of a metadata answer: the checks of the policy that need no bytes of
// a file, and the host of each file. It returns what Render hides, by version and by file path, and every block.
// A version whose files are all blocked is hidden as a whole.
func (r *request) decideAll(facts []versionFacts) (map[string]bool, []decision) {
	hidden := make(map[string]bool)
	var blocks []decision
	for i := range facts {
		vf := &facts[i]
		if len(vf.files) == 0 {
			if d := r.decide(vf, nil); d.Action != policy.ActionServe {
				hidden[vf.v.Version] = true
				blocks = append(blocks, decision{d, vf.subject(nil)})
			}
			continue
		}
		served := false
		for j := range vf.files {
			ff := &vf.files[j]
			d := r.decide(vf, ff)
			if d.Action == policy.ActionServe && !r.fileHostAllowed(ff.f.Source) {
				d = hostRefused()
			}
			if d.Action == policy.ActionServe {
				served = true
				continue
			}
			hidden[ff.f.Path] = true
			blocks = append(blocks, decision{d, vf.subject(ff)})
		}
		if !served {
			hidden[vf.v.Version] = true
		}
	}
	return hidden, blocks
}
