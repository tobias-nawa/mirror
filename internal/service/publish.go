// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/service/entries"
	"github.com/tobias-nawa/mirror/internal/store"
)

// codePublishTimeChanged is the alert of decision 0043, which the audit log entry carries as its code.
const codePublishTimeChanged = "publish-time-changed"

// pin is one publish time that a request read from the upstream, and where the time in force goes.
type pin struct {
	key      store.PublishKey
	upstream time.Time
	// out receives the time in force: the stored one, or the upstream one at first sight.
	out *time.Time
	// stored is the time in the database when it differs from upstream, for the audit log entry.
	stored time.Time
	isNew  bool
}

func (r *request) newPin(key store.PublishKey, upstream time.Time, out *time.Time) *pin {
	return &pin{key: key, upstream: upstream.UTC(), out: out}
}

// pinAll applies decision 0043: the first publish time mirror sees for a version or a file is kept for good. A
// time the upstream states for the first time is stored; a later, different one changes nothing and is written to
// the audit log once per node and value. The new times and the audit log entries commit in one transaction.
func (r *request) pinAll(ctx context.Context, pins []*pin) error {
	var writes []*pin
	for _, p := range pins {
		stored, err := r.c.st.PublishTime(ctx, p.key)
		switch {
		case errors.Is(err, store.ErrNotFound):
			*p.out = p.upstream
			if !p.upstream.IsZero() {
				p.isNew = true
				writes = append(writes, p)
			}
		case err != nil:
			return fmt.Errorf("read the publish time: %w", err)
		default:
			*p.out = stored.Published
			if !p.upstream.IsZero() && !sameMicros(stored.Published, p.upstream) &&
				!r.c.changes.seen(p.key, p.upstream) {
				p.stored = stored.Published
				writes = append(writes, p)
			}
		}
	}
	if len(writes) == 0 {
		return nil
	}
	var changes []alerts.Change
	err := r.c.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		changes = changes[:0]
		for _, p := range writes {
			c, err := r.writePin(ctx, a, p)
			if err != nil {
				return err
			}
			changes = append(changes, c)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if r.c.alerts != nil {
		r.c.alerts.Log(changes...)
	}
	for _, p := range writes {
		if !p.stored.IsZero() {
			r.c.changes.add(p.key, p.upstream)
		}
	}
	return nil
}

// writePin stores a new time, or writes the audit log entry of a changed one with its alert publish-time-changed.
// A time another request stored between the read and this write counts as the stored one.
func (r *request) writePin(ctx context.Context, a *store.Agreed, p *pin) (alerts.Change, error) {
	if p.isNew {
		err := a.PutPublishTime(ctx, store.PublishTime{PublishKey: p.key, Published: p.upstream, FirstSeen: r.now})
		var conflict *store.PublishTimeConflict
		if !errors.As(err, &conflict) {
			return alerts.Change{}, err
		}
		*p.out, p.stored = conflict.Stored.Published, conflict.Stored.Published
	}
	if r.c.alerts == nil {
		r.c.logger.Warn("alert: the upstream states another publish time than the one stored",
			"alert", codePublishTimeChanged, "mirror", r.m.name, "version", logText(p.key.String()),
			"stored", p.stored.Format(time.RFC3339Nano), "upstream", p.upstream.Format(time.RFC3339Nano))
	}
	entry, err := r.c.log.Append(ctx, a.AuditLog(), r.event(audit.PublishTimeChange, subject{pkg: p.key.Package,
		version: p.key.Version, file: p.key.File}, codePublishTimeChanged, []audit.Note{
		{Name: "stored", Value: p.stored.Format(time.RFC3339Nano)},
		{Name: "upstream", Value: p.upstream.Format(time.RFC3339Nano)},
	}))
	if err != nil || r.c.alerts == nil {
		return alerts.Change{}, err
	}
	// The two times are values from an upstream: they stay in the entry, never in the subject.
	return r.c.alerts.RaiseIn(ctx, a.AuditLog(), alerts.Event{Kind: codePublishTimeChanged,
		Subject: r.alertSubject(p.key.Package, p.key.Version, p.key.File), Entry: &entry})
}

// sameMicros compares two times at the precision the store keeps.
func sameMicros(a, b time.Time) bool { return a.UnixMicro() == b.UnixMicro() }

// maxReported bounds the changed times a node remembers as written to the audit log. Starting value. When it is
// full, it starts empty again, and a change still seen is written once more.
const maxReported = 4096

// reportedTimes remembers the changed publish times this node wrote to the audit log, so that every request for a
// version list does not write the same entry again.
type reportedTimes struct {
	mu sync.Mutex
	m  map[string]bool
}

func reportKey(k store.PublishKey, t time.Time) string {
	return k.String() + " " + strconv.FormatInt(t.UnixMicro(), 10)
}

func (rt *reportedTimes) seen(k store.PublishKey, t time.Time) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.seenMap()[reportKey(k, t)]
}

func (rt *reportedTimes) add(k store.PublishKey, t time.Time) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.seenMap()) >= maxReported {
		rt.m = nil
	}
	rt.seenMap()[reportKey(k, t)] = true
}

func (rt *reportedTimes) seenMap() map[string]bool {
	if rt.m == nil {
		rt.m = make(map[string]bool)
	}
	return rt.m
}

// recordSight stores that the upstream metadata listed the version of a pulled file, whatever the decision, so that
// a version without a publish time or a hash record can be asked for later (docs/concepts/04-policy-model.md). Only
// the package type, the name in its normal form, the exact key of the version, and the time are kept; a name or
// version that the rules of the type refuse is not stored. A failed write blocks nothing and serves nothing: the
// decision stands, and the version can be pulled again.
func (r *request) recordSight(ctx context.Context, v ecosystem.Version) {
	rules, ok := entries.RulesOf(r.m.typ)
	if !ok {
		return
	}
	name, err := rules.Normalize(v.Package)
	if err != nil {
		return
	}
	version, err := rules.ExactKey(v.Version)
	if err != nil {
		return
	}
	if seen, err := r.c.st.VersionSighted(ctx, r.m.typ, r.m.recordScope(), version, name); err == nil && seen {
		return
	}
	err = r.c.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		return a.PutVersionSight(ctx, store.VersionSight{Mirror: r.m.recordScope(), Type: r.m.typ, Package: name,
			Version: version, FirstSeen: r.now})
	})
	if err != nil {
		r.c.logger.Error("the sight of a version cannot be stored", "mirror", r.m.name, "error", logErr(err))
	}
}
