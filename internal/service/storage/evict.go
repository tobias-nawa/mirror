// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package storage

import (
	"context"
	"errors"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/cache"
	"github.com/tobias-nawa/mirror/internal/store"
)

// EvictBlob ends every use of a blob in the cache of this node and deletes its file (evictBlob), with an audit
// log entry for each use in one transaction. The hash records stay. A pin refuses it; a blob that is being sent is
// left, and the call can be sent again.
func (o *Ops) EvictBlob(ctx context.Context, who service.APICaller, sum string) error {
	if err := o.api.Require(who, scopeCacheWrite); err != nil {
		return err
	}
	ev := o.api.Evictor()
	if ev == nil || !shaPattern.MatchString(sum) {
		return errNoBlob
	}
	_, err := ev.Evict(ctx, cache.Request{Sums: []string{sum},
		Change: func(fn func(*store.Agreed) error) error {
			return o.api.Change(ctx, func(tx *store.Agreed) error { return busyProblem(fn(tx)) })
		},
		Entry: func(tx *store.Agreed, e audit.Event) error {
			if err := o.api.AppendAudit(ctx, tx, who, e); err != nil {
				return o.api.AuditUnavailable()
			}
			return nil
		}})
	var p *service.Problem
	switch {
	case err == nil, errors.As(err, &p):
		return err
	case errors.Is(err, cache.ErrNoBlob):
		return errNoBlob
	case errors.Is(err, cache.ErrPinned):
		return service.NewProblem(service.ProblemPinned, err.Error()+"; remove the pin first")
	}
	return o.api.ReadFailed("the uses of the blob", err)
}

// busyProblem turns a blob that is being sent into wrong-state, which rolls the transaction back.
func busyProblem(err error) error {
	if errors.Is(err, cache.ErrBusy) {
		return service.NewProblem(service.ProblemWrongState, "the blob is being sent, and nothing changed; send "+
			"the request again")
	}
	return err
}
