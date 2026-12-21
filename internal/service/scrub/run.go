// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package scrub

import (
	"context"
	"strconv"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/store"
)

// run is one pass that runs.
type run struct {
	j        *Job
	p        store.ScrubProgress
	interval time.Duration
	limit    *blob.RateLimit
	// saved is when the position was stored last; slow is set once the pass raised scrub-slow.
	saved time.Time
	slow  bool
}

// visit handles the finding of one entry, moves the position past it, and stores the position every saveEvery.
func (r *run) visit(ctx context.Context, f blob.Finding) error {
	if err := r.j.finding(ctx, f); err != nil {
		return err
	}
	if f.Stray == "" {
		r.p.Area, r.p.After, r.p.Percent = f.Area.String(), f.Digest.String(), percent(f.Area, f.Digest)
	}
	now := r.j.opts.Now()
	if !r.slow && now.Sub(r.p.PassStartedAt) > r.interval {
		r.slow = true
		r.j.raise(ctx, alerts.Event{Kind: kindSlow})
	}
	if now.Sub(r.saved) < saveEvery {
		return nil
	}
	r.saved = now
	r.reload()
	return r.j.opts.Store.PutScrubProgress(ctx, r.p)
}

// reload takes the settings in force for the rest of the pass. Settings that are not above zero are not in force:
// the config refuses them, so the pass keeps its own.
func (r *run) reload() {
	s := r.j.opts.Settings()
	if s.Interval > 0 {
		r.interval = s.Interval
	}
	if s.Rate > 0 {
		r.limit.Set(s.Rate)
	}
}

// finish records the end of the pass. A pass within the interval ends scrub-slow; a longer one raises it.
func (r *run) finish(ctx context.Context) error {
	now := r.j.opts.Now().UTC()
	took := now.Sub(r.p.PassStartedAt)
	done := store.ScrubProgress{LastStartedAt: r.p.PassStartedAt, LastFinishedAt: now}
	if err := r.j.opts.Store.PutScrubProgress(ctx, done); err != nil {
		return err
	}
	r.j.opts.Logger.Info("a pass of the scrub finished", "duration", took.Round(time.Second))
	if took > r.interval {
		if !r.slow {
			r.j.raise(ctx, alerts.Event{Kind: kindSlow})
		}
		return nil
	}
	if a := r.j.opts.Alerts; a != nil {
		// A failed clear is tried again at the end of the next pass.
		if err := a.Clear(ctx, kindSlow, alerts.Subject{}); err != nil {
			r.j.opts.Logger.Error("the alert scrub-slow cannot be cleared", "error", err)
		}
	}
	return nil
}

// finding handles one finding that is not a good file. Only an error of Record stops the pass: a file that cannot
// be read now is read again in the next pass.
func (j *Job) finding(ctx context.Context, f blob.Finding) error {
	switch {
	case f.OK():
		return nil
	case f.Stray != "":
		// The name is not logged: it is not a name of the layout and can hold any byte.
		j.opts.Logger.Warn("the scrub found an entry that is not a stored file and leaves it", "area", f.Area.String())
		return nil
	case f.Found.IsZero():
		j.opts.Logger.Error("the scrub cannot read a stored file", "area", f.Area.String(),
			"sha256", f.Digest.String(), "error", f.Err)
		return nil
	}
	if j.opts.Record != nil {
		if err := j.opts.Record(ctx, f); err != nil {
			return err
		}
	}
	j.opts.Logger.Warn("the scrub found a stored file whose content does not match its name", "area",
		f.Area.String(), "sha256", f.Digest.String(), "found", f.Found.String(), "quarantined", f.Quarantined)
	if f.Err != nil {
		j.opts.Logger.Error("a damaged file cannot be moved to quarantine", "sha256", f.Digest.String(), "error", f.Err)
	}
	j.damaged(ctx, f)
	return nil
}

// damaged writes the audit log entry blob.damage with both hashes and raises blob-damaged with a link to it, in one
// transaction (docs/concepts/09-storage-and-cache.md, "On a mismatch", step 2). The subject names the file; the
// hashes stay in the entry. An entry that cannot be written is logged, and the alert is raised without it.
func (j *Job) damaged(ctx context.Context, f blob.Finding) {
	ev := alerts.Event{Kind: kindDamaged, Subject: j.subject(ctx, f.Digest)}
	if j.opts.Audit == nil {
		j.raise(ctx, ev)
		return
	}
	var change alerts.Change
	err := j.opts.Store.WriteAudit(ctx, func(w *store.AuditWriter) error {
		entry, err := j.opts.Audit.Append(ctx, w, damageEntry(j.opts.Now(), f, ev.Subject))
		if err != nil || j.opts.Alerts == nil {
			return err
		}
		e := ev
		e.Entry = &entry
		change, err = j.opts.Alerts.RaiseIn(ctx, w, e)
		return err
	})
	switch {
	case err != nil:
		j.opts.Logger.Error("the audit log entry of a damaged file cannot be written", "error", err)
		j.raise(ctx, ev)
	case j.opts.Alerts == nil:
		j.raise(ctx, ev)
	default:
		j.opts.Alerts.Log(change)
	}
}

// damageEntry is the entry blob.damage of a finding: the file by its hash record, the expected and the found
// hash, and that the scrub found it.
func damageEntry(now time.Time, f blob.Finding, s alerts.Subject) audit.Event {
	return audit.Event{Time: now, Kind: audit.BlobDamage, Actor: audit.System, Package: s.Package, Version: s.Version,
		File: s.File, Code: kindDamaged, Notes: []audit.Note{
			{Name: "type", Value: s.Type},
			{Name: "expected_sha256", Value: f.Digest.String()},
			{Name: "found_sha256", Value: f.Found.String()},
			{Name: "area", Value: f.Area.String()},
			{Name: "quarantined", Value: strconv.FormatBool(f.Quarantined)},
			{Name: "found_by", Value: "scrub"},
		}}
}

// subject names a damaged file by the first hash record of its name: by package, version, and file, never by its
// hash or its place on disk (docs/concepts/12-alerts-and-metrics.md, "What an alert never contains"). A file without
// a record, or a failed read, gives the empty subject, and the log line has the hash.
func (j *Job) subject(ctx context.Context, d blob.Digest) alerts.Subject {
	var sum [32]byte
	copy(sum[:], d.Bytes())
	keys, err := j.opts.Store.HashKeysOf(ctx, sum, 1)
	if err != nil {
		j.opts.Logger.Error("the hash record of a damaged file cannot be read", "error", err)
	}
	if len(keys) == 0 {
		return alerts.Subject{}
	}
	k := keys[0]
	return alerts.Subject{Type: k.Type, Package: k.Package, Version: k.Version, File: k.File}
}

// raise raises the alert of ev apart from the pass: the alert state holds a raise that cannot be written in memory
// until the database answers, and a pass never stops for it. Without alert state, the alert is a log line.
func (j *Job) raise(ctx context.Context, ev alerts.Event) {
	if j.opts.Alerts == nil {
		j.opts.Logger.Warn("alert: "+ev.Kind, "alert", ev.Kind)
		return
	}
	_ = j.opts.Alerts.Raise(context.WithoutCancel(ctx), ev)
}
