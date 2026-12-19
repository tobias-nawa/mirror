// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/policy"
)

// Feed answers check 3 of the policy model: whether the malware feed lists a version, and when the feed was last
// read.
//
// TODO(#32): the feed entries in the database implement it.
type Feed interface {
	// Lookup returns what the feed data says about one version. typ is the package type, pkg the name as the
	// adapter reports it. An error blocks the version with feed-unavailable.
	Lookup(ctx context.Context, typ, pkg, version string) (policy.Feed, error)
}

// noFeed is the feed of a core that has none: it was never read, so every version is blocked with
// feed-unavailable.
type noFeed struct{}

func (noFeed) Lookup(context.Context, string, string, string) (policy.Feed, error) {
	return policy.Feed{}, nil
}

// lookupFeed asks the feed and turns an error into the unknown state, which blocks.
func (r *request) lookupFeed(ctx context.Context, pkg, version string) policy.Feed {
	f, err := r.c.feed.Lookup(ctx, r.m.typ, pkg, version)
	if err != nil {
		r.c.logger.Warn("the feed lookup failed", "mirror", r.m.name, "error", logErr(err))
		return policy.Feed{}
	}
	return f
}
