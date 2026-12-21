// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package exemptions holds the operations of the API on exemptions and the requests for them
// (docs/concepts/04-policy-model.md, "Entries and exemptions"; docs/concepts/05-roles-and-auth.md;
// docs/screens/exemptions.md). A developer asks for an exemption for one exact version on the user API; a security
// admin or an admin approves or rejects it, grants one without a request, shortens, or revokes one on the admin API.
// A request is never approved by the user who made it unless policy.approve_own_request is on, and then the approval
// raises the alert own-approval; a grant without a request is an own approval. An exemption lifts the publish time
// check and the cooldown of its version on its mirror and nothing else, and stops at its expiry. The exemptions of
// the config file are read only.
package exemptions

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/entries"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The scopes of docs/concepts/05-roles-and-auth.md.
const (
	scopeRequest  = "exemptions.request"
	scopeApprove  = "exemptions.approve"
	scopeSettings = "settings.read"
)

// alertOwnApproval is the alert of an own approval (docs/concepts/12-alerts-and-metrics.md, decision 0029).
const alertOwnApproval = "own-approval"

// MyRequestPath is the path of a request of the caller, for Location and for existing.
func MyRequestPath(id string) string { return "/api/v1/me/exemption-requests/" + id }

// ExemptionPath is the path of an exemption.
func ExemptionPath(id string) string { return "/api/v1/exemptions/" + id }

// Ops are the operations on exemptions and requests.
type Ops struct {
	api *service.API
}

// New returns the operations on the API part of the core.
func New(api *service.API) *Ops { return &Ops{api: api} }

// normalize checks a name and a version by the rules of the package type typ, as the policy reads an exemption,
// and returns the name in its normal form and the version as its exact key.
func normalize(typ, pkg, version string) (string, string, error) {
	r, ok := entries.RulesOf(typ)
	if !ok {
		return "", "", service.Invalid("/mirror", "mirror has no adapter for the package type of this mirror")
	}
	g, err := policy.NormalizeGrant(r.Normalize, r.ExactKey, policy.Grant{Package: pkg, Version: version,
		Owner: "-", Reason: "-", Expires: time.Unix(1, 0)})
	var ee *policy.EntryError
	if errors.As(err, &ee) {
		return "", "", service.Invalid("/"+ee.Field, ee.Message)
	}
	if err != nil {
		return "", "", err
	}
	return g.Package, g.Version, nil
}

// target is a checked mirror, package, and version.
type target struct {
	mirror, typ, pkg, version, key string
	// raw is the name as the client wrote it, which the store may hold where the adapter keeps it so.
	raw string
}

// checkTarget checks the mirror, the package, the version, and the texts of a body: a mirror that exists, texts the
// audit log takes, and one exact version that the client of the package type can ask for. The name is kept in its
// normal form, and the version as the client sent it.
func (o *Ops) checkTarget(mirror, pkg, version string, texts map[string]string) (target, error) {
	if err := checkTexts(texts); err != nil {
		return target{}, err
	}
	for name, v := range map[string]string{"package": pkg, "version": version} {
		if err := audit.CheckField(name, v); err != nil {
			return target{}, service.Invalid("/"+name, err.Error())
		}
	}
	mc := o.api.Settings().Mirrors[mirror]
	if mc == nil {
		return target{}, service.Invalid("/mirror", "no mirror of this name exists; check the name")
	}
	n, key, err := normalize(mc.Type, pkg, version)
	if err != nil {
		return target{}, err
	}
	return target{mirror: mirror, typ: mc.Type, pkg: n, version: version, key: keyOf(mirror, n, key), raw: pkg}, nil
}

// checkTexts checks texts a person wrote, by name: required, and by the rules of the audit log.
func checkTexts(texts map[string]string) error {
	for name, v := range texts {
		if v == "" {
			return service.Invalid("/"+name, "required")
		}
		if err := audit.CheckField(name, v); err != nil {
			return service.Invalid("/"+name, err.Error())
		}
	}
	return nil
}

// exemptable reports whether an exemption can lift d (docs/concepts/04-policy-model.md, "Reason codes"): a block
// with cooldown-active or publish-time-missing. Anything else gets not-exemptable with the code.
func exemptable(d policy.Decision) error {
	if d.Action == policy.ActionBlock && (d.Code == policy.CodeCooldownActive ||
		d.Code == policy.CodePublishTimeMissing) {
		return nil
	}
	if d.Action == policy.ActionServe {
		return service.NewProblem(service.ProblemNotExemptable, "the version is served now ("+string(d.Code)+
			"); an exemption lifts cooldown-active and publish-time-missing only")
	}
	return service.NewProblem(service.ProblemNotExemptable, "the version is blocked with "+string(d.Code)+
		"; an exemption lifts cooldown-active and publish-time-missing only")
}

// mayApproveOwn reports whether policy.approve_own_request is on.
func (o *Ops) mayApproveOwn() bool {
	v := o.api.Settings().Policy.ApproveOwnRequest
	return v != nil && *v
}

var errOwnRequest = service.NewProblem(service.ProblemOwnRequest, "the request is your own, and "+
	"policy.approve_own_request is off; another security admin or admin approves it")

var errIgnored = service.NewProblem(service.ProblemSettingsIgnored, "database.ignore_settings is true, so the "+
	"exemptions of the database are not used and cannot change; change the config file and reload it")

// checkWritable refuses a change of an exemption while database.ignore_settings makes the file the whole truth.
func (o *Ops) checkWritable() error {
	if o.api.Settings().Database.IgnoreSettings {
		return errIgnored
	}
	return nil
}

// checkExpires checks an expiry: given, after now, at most policy.exemption_max_lifetime ahead, and not after
// cooldownEnd when the version is blocked by its cooldown: from then on the exemption lifts nothing, and only
// widens what a later block, such as a changed publish time, would let through (decision 0071).
func (o *Ops) checkExpires(t, now, cooldownEnd time.Time) error {
	switch {
	case t.IsZero() || !t.After(now):
		return service.Invalid("/expires", "required, after "+timeText(now))
	case t.Sub(now) > o.maxLifetime():
		return service.Invalid("/expires", "longer than policy.exemption_max_lifetime allows; choose an earlier "+
			"expiry")
	case !cooldownEnd.IsZero() && t.After(cooldownEnd):
		return service.Invalid("/expires", "after the end of the cooldown of the version, "+timeText(cooldownEnd)+
			", when the exemption would lift nothing; choose that time or an earlier one")
	}
	return nil
}

// maxLifetime is policy.exemption_max_lifetime; the default of decision 0071 when the settings have none.
func (o *Ops) maxLifetime() time.Duration {
	if d := o.api.Settings().Policy.ExemptionMaxLifetime; d != nil {
		return *d
	}
	return defaultMaxLifetime
}

// defaultMaxLifetime is the default of policy.exemption_max_lifetime (decision 0071).
const defaultMaxLifetime = 30 * 24 * time.Hour

// notSeen is the problem of a version that mirror never read.
var notSeen = service.NewProblem(service.ProblemVersionNotSeen, "mirror holds no record of this version; pull it "+
	"once, the pull is blocked and records the version, then ask again")

// decideTarget decides the version of t from the stored facts; a version mirror never read gets version-not-seen.
func (o *Ops) decideTarget(ctx context.Context, t target) (policy.Decision, error) {
	d, err := o.api.Decide(ctx, t.mirror, t.pkg, t.raw, t.version)
	switch {
	case errors.Is(err, service.ErrNotSeen):
		return d, notSeen
	case err != nil:
		return d, o.api.ReadFailed("the decision for this version", err)
	}
	return d, nil
}

// cooldownEnd is the end of the block of d when it is the cooldown, and zero otherwise.
func cooldownEnd(d policy.Decision) time.Time {
	if d.Action == policy.ActionBlock && d.Code == policy.CodeCooldownActive {
		return d.Until
	}
	return time.Time{}
}

// parseID reads the number of an object of the database; a file id, which starts with "f", gives file true.
func parseID(raw string, missing error) (id int64, file bool, err error) {
	if !service.IDPattern.MatchString(raw) {
		return 0, false, service.Invalid("id", "an id is 1 to 64 characters A to Z, a to z, 0 to 9, _, and -")
	}
	if strings.HasPrefix(raw, "f") {
		return 0, true, nil
	}
	id, perr := strconv.ParseInt(raw, 10, 64)
	if perr != nil || id < 1 {
		return 0, false, missing
	}
	return id, false, nil
}

// matchTag returns precondition-failed when the object changed since the client read it.
func matchTag(current, sent string) error {
	if current != sent {
		return service.NewProblem(service.ProblemPreconditionFailed, "the object changed since it was read; "+
			"read it again and decide again")
	}
	return nil
}

// event is the audit log entry of a change of an exemption or a request.
func event(kind audit.Kind, t target, reason string, notes ...audit.Note) audit.Event {
	return audit.Event{Kind: kind, Mirror: t.mirror, Package: t.pkg, Version: t.version, Reason: reason,
		Notes: notes}
}

func note(name string, id int64) audit.Note {
	return audit.Note{Name: name, Value: strconv.FormatInt(id, 10)}
}

// ownApproval is the note that marks an own approval in the audit log, and the alert it raises.
var ownApproval = audit.Note{Name: "approval", Value: "own"}

// raiseOwnApproval raises the alert own-approval in the transaction of the change, linked to its entry e. The
// approver me is its cause, so me cannot acknowledge it (decision 0051). Without an alert state it does nothing.
func (o *Ops) raiseOwnApproval(ctx context.Context, tx *store.Agreed, e audit.Entry, t target, me int64) (
	alerts.Change, error) {
	al := o.api.Alerts()
	if al == nil {
		return alerts.Change{}, nil
	}
	return al.RaiseIn(ctx, tx.AuditLog(), alerts.Event{Kind: alertOwnApproval, Subject: alerts.Subject{
		Mirror: t.mirror, Type: t.typ, Package: t.pkg, Version: t.version}, Entry: &e, Cause: audit.User(me)})
}

// logOwnApproval logs the alert own-approval after the commit. Without an alert state the line names ids only,
// never a text from the request, not even the mirror name: the exemption id leads to the rest.
func (o *Ops) logOwnApproval(c alerts.Change, exemption, user int64) {
	if al := o.api.Alerts(); al != nil {
		al.Log(c)
		return
	}
	o.api.Logger().Warn("alert: an exemption was approved by the user it is for", "alert", alertOwnApproval,
		"exemption", exemption, "user", user)
}

// readFailed is the answer to a read of one object: not-found, the same answer as for an object the caller may not
// see, so an id tells nothing; internal for any other error.
func (o *Ops) readFailed(what string, missing, err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return missing
	}
	return o.api.ReadFailed(what, err)
}

// active returns the active exemption of the database with the key of t, if there is one.
func active(ctx context.Context, tx *store.Agreed, t target, now time.Time) (store.Exemption, bool, error) {
	rows, err := tx.Exemptions(ctx, t.mirror)
	if err != nil {
		return store.Exemption{}, false, err
	}
	for _, e := range rows {
		if !now.Before(e.Expires) {
			continue
		}
		n, key, err := normalize(e.Type, e.Package, e.Version)
		if err == nil && keyOf(e.Mirror, n, key) == t.key {
			return e, true, nil
		}
	}
	return store.Exemption{}, false, nil
}

// alreadyExempt is the problem of a version that an active exemption of the database covers.
func alreadyExempt(id int64) error {
	return &service.Problem{Code: service.ProblemAlreadyExists, Existing: ExemptionPath(strconv.FormatInt(id, 10)),
		Detail: "an active exemption for this version exists already; read it at the path in existing"}
}
