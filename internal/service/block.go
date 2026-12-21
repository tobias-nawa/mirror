// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// event builds an audit log event of this request.
func (r *request) event(kind audit.Kind, s subject, code string, notes []audit.Note) audit.Event {
	return audit.Event{
		Time: r.now, Kind: kind, Actor: r.caller.actor, Port: audit.RepositoryPort, Address: r.caller.addr,
		Mirror: r.m.name, Package: s.pkg, Version: s.version, File: s.file, Code: code, Notes: notes,
	}
}

// writeAudit appends one entry in a transaction of its own.
func (r *request) writeAudit(ctx context.Context, e audit.Event) error {
	return r.writeAlerting(ctx, e, "")
}

// writeAlerting appends one entry in a transaction of its own and, when kind is set, raises the alert kind of the
// event in the same transaction, so the block and its alert commit together. The alert names the file of the event.
func (r *request) writeAlerting(ctx context.Context, e audit.Event, kind string) error {
	var change alerts.Change
	err := r.c.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		entry, err := r.c.log.Append(ctx, w, e)
		if err != nil || kind == "" {
			return err
		}
		change, err = r.c.alerts.RaiseIn(ctx, w, alerts.Event{Kind: kind, Subject: r.alertSubject(e.Package,
			e.Version, e.File), Entry: &entry})
		return err
	})
	if err == nil && kind != "" {
		r.c.alerts.Log(change)
	}
	return err
}

// alertSubject is the subject of an alert about a file of this request.
func (r *request) alertSubject(pkg, version, file string) alerts.Subject {
	return alerts.Subject{Mirror: r.m.name, Type: r.m.typ, Package: pkg, Version: version, File: file}
}

// blocked answers a block: it writes the audit log entry, raises the alert the decision names, and refuses with
// the reason code and its message. A block whose entry cannot be written is refused with audit-unavailable.
func (r *request) blocked(ctx context.Context, s subject, d policy.Decision, notes ...audit.Note) ecosystem.Answer {
	if d.Action == policy.ActionNone {
		return refuse(r.req, string(policy.CodeNoQuorum), "this node of mirror cannot decide now, because it "+
			"lost contact with the cluster; retry, or use another node")
	}
	kind := ""
	switch {
	case d.Alert && r.c.alerts != nil:
		// The alert commits with the block; the entry holds the hashes or the reports.
		kind = alertOf(d)
	case d.Alert:
		r.alertLine(s, d)
	}
	if d.Code != codeFileHostRefused {
		notes = append(notes, audit.Note{Name: "check", Value: strconv.Itoa(d.Check)})
	}
	e := r.event(audit.PackageBlock, s, string(d.Code), notes)
	e.WouldBlock = string(d.WouldBlock)
	if err := r.writeAlerting(ctx, e, kind); err != nil {
		r.c.logger.Error("the audit log entry of a block cannot be written", "mirror", r.m.name, "error", logErr(err))
		if kind != "" {
			// The alert did not commit with the entry: the line says it now, and a raise of its own stores it, or
			// holds it in memory until the database answers.
			r.alertLine(s, d)
			_ = r.c.alerts.Raise(context.WithoutCancel(ctx), alerts.Event{Kind: kind, Subject: r.alertSubject(s.pkg,
				s.version, s.file)})
		}
		return refuse(r.req, codeAuditUnavailable, msgAuditUnavailable)
	}
	return refuse(r.req, string(d.Code), r.message(s, d))
}

// alertVoided is the alert of a release that a new feed report ended (docs/concepts/12-alerts-and-metrics.md).
const alertVoided = "malware-release-voided"

// alertOf is the kind of the alert that the block d raises: a malware block raises one only when a new report
// ended a release, every other alert is named by its code.
func alertOf(d policy.Decision) string {
	if d.Code == policy.CodeMalware {
		return alertVoided
	}
	return string(d.Code)
}

// alertLine logs the alert of the block d of s.
func (r *request) alertLine(s subject, d policy.Decision) {
	msg := "alert: a file differs from its hash record"
	if alertOf(d) == alertVoided {
		msg = "alert: a new malware feed report ended a release"
	}
	r.c.logger.Error(msg, "alert", alertOf(d), "mirror", r.m.name, "package", logText(s.pkg),
		"version", logText(s.version), "file", logText(s.file))
}

// blockNewest answers a metadata request whose every version is hidden with the block of the newest one: the one
// with the latest publish time, or the last one the upstream lists.
func (r *request) blockNewest(ctx context.Context, blocks []decision) ecosystem.Answer {
	if len(blocks) == 0 {
		return refuse(r.req, codePolicyUnavailable, "mirror cannot decide this request; retry later, or tell the "+
			"operator")
	}
	newest := blocks[len(blocks)-1]
	for _, b := range blocks {
		if b.subject.published.After(newest.subject.published) {
			newest = b
		}
	}
	return r.blocked(ctx, newest.subject, newest.Decision)
}

// message says what was blocked, why, and what to do (docs/contribute/style.md, "Error messages and screen text").
//
// TODO(#31): a link to the page of the version on the user web UI when user.public_url is set.
func (r *request) message(s subject, d policy.Decision) string {
	what := "blocked " + r.m.typ + " package " + s.pkg
	if s.version != "" {
		what += " " + s.version
	}
	what += " (" + string(d.Code) + "): "
	return what + reason(s, d, r.now)
}

func reason(s subject, d policy.Decision, now time.Time) string {
	switch d.Code {
	case policy.CodeCooldownActive:
		return fmt.Sprintf("it was published %s ago and the cooldown is %s. Retry after %s, or ask an admin for "+
			"an exemption.", span(now.Sub(s.published)), span(d.Until.Sub(s.published)),
			d.Until.UTC().Format(time.RFC3339))
	case policy.CodePublishTimeMissing:
		return "the upstream states no publish time, so its age is unknown. Ask an admin for an exemption."
	case policy.CodePrivateNamespace:
		return "the name is in a private namespace that this mirror does not serve, so mirror does not ask the " +
			"upstream. Use the mirror of your internal registry."
	case policy.CodeDenyList:
		return "an admin put it on the deny list. Use another version, or ask an admin."
	case policy.CodeMalware:
		return "the malware feed reports this version. Use another version."
	case policy.CodeFeedUnavailable:
		return "mirror has no current malware feed data, so it cannot check this version. Retry later, or tell " +
			"the operator."
	case policy.CodeHashMissing:
		return "the upstream states no hash for file " + s.file + ", so mirror cannot verify it. Use another " +
			"version."
	case policy.CodeHashMismatch:
		return "the upstream now states or sends other content than mirror recorded when it first saw this " +
			"version. Use another version, and tell the operator."
	case policy.CodeInstallScript:
		return "the version runs an install script, and this mirror blocks install scripts. Use another " +
			"version, or ask an admin."
	case codeFileHostRefused:
		return "the upstream metadata names file " + s.file + " on a host that is neither the upstream nor a " +
			"file host of this mirror, so mirror does not fetch it. Tell the operator."
	case policy.CodeExternalSource:
		return "a dependency of this version comes from outside the registry, past the checks of mirror. Use " +
			"another version, or ask an admin."
	}
	return "mirror cannot read the policy of this mirror. Retry later, or tell the operator."
}

// span writes a duration in the largest whole unit: days, hours, or minutes. A publish time in the future gives a
// negative age, written as 0 minutes.
func span(d time.Duration) string {
	unit := func(n int64, name string) string {
		if n == 1 {
			return "1 " + name
		}
		return strconv.FormatInt(n, 10) + " " + name + "s"
	}
	switch {
	case d >= 24*time.Hour:
		return unit(int64(d/(24*time.Hour)), "day")
	case d >= time.Hour:
		return unit(int64(d/time.Hour), "hour")
	}
	return unit(max(int64(d/time.Minute), 0), "minute")
}
