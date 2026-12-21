// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package exemptions

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// GrantRequest is the body of createExemption as the client sent it.
type GrantRequest struct {
	Mirror, Package, Version, Owner, Reason string
	Expires                                 time.Time
}

// ExemptionParams are the query parameters of listExemptions.
var ExemptionParams = []string{"mirror", "package", "state", "source", "sort", "limit", "cursor"}

var errNoExemption = service.NewProblem(service.ProblemNotFound, "no exemption has this id; list the exemptions "+
	"for their ids")

var errInFile = service.NewProblem(service.ProblemSetInFile, "the exemption is an entry of the config file, so it "+
	"is read only; change it in the file and reload it")

// Approve approves an open request with an expiry (approveExemptionRequest): it grants an exemption for exactly the
// version of the request, owned by the requester. The requester approves only while policy.approve_own_request is
// on; such an approval is written to the audit log as an own approval and raises the alert own-approval. body
// decodes the expiry after the check of the scope.
func (o *Ops) Approve(ctx context.Context, who service.APICaller, rawID string, ifMatch []string,
	body func(expires *time.Time) error) (RequestView, error) {
	if err := o.api.Require(who, scopeApprove); err != nil {
		return RequestView{}, err
	}
	var expires time.Time
	if err := body(&expires); err != nil {
		return RequestView{}, err
	}
	tag, err := service.IfMatch(ifMatch)
	if err != nil {
		return RequestView{}, err
	}
	now := o.api.Now()
	if err := o.checkExpires(expires, now, time.Time{}); err != nil {
		return RequestView{}, err
	}
	a, err := o.approval(ctx, who, rawID)
	if err != nil {
		return RequestView{}, err
	}
	r, t, me, own := a.r, a.t, a.me, a.own
	names, err := o.api.UserNames(ctx)
	if err != nil {
		return RequestView{}, err
	}
	var granted int64
	var raised alerts.Change
	out, err := o.decide(ctx, who, r.ID, tag, func(tx *store.Agreed, r *store.ExemptionRequest, _ target) error {
		// The cap of the cooldown comes from the request as the transaction reads it, which is open.
		if err := o.checkExpires(expires, now, r.BlockUntil); err != nil {
			return err
		}
		e, err := o.grant(ctx, tx, t, store.Exemption{Owner: names[r.RequesterID], Reason: r.Reason,
			Expires: expires, RequestID: r.ID, RequestedBy: r.RequestedBy, ApprovedBy: userActor(me),
			ApprovedAt: now})
		if err != nil {
			return err
		}
		granted = e.ID
		r.State, r.DecidedBy, r.ExemptionID = store.RequestApproved, userActor(me), e.ID
		notes := []audit.Note{note("request", r.ID), note("exemption", e.ID),
			{Name: "expires", Value: timeText(expires)}}
		if !own {
			return o.api.AppendAudit(ctx, tx, who, event(audit.ExemptionApprove, t, r.Reason, notes...))
		}
		entry, err := o.api.AppendAuditEntry(ctx, tx, who, event(audit.ExemptionApprove, t, r.Reason,
			append(notes, ownApproval)...))
		if err == nil {
			raised, err = o.raiseOwnApproval(ctx, tx, entry, t, me)
		}
		return err
	})
	if err == nil && own {
		o.logOwnApproval(raised, granted, me)
	}
	return out, err
}

// approvalOf is a request that the caller may approve now: the request, its checked target, the caller as a
// user, and whether the request is the caller's own.
type approvalOf struct {
	r   store.ExemptionRequest
	t   target
	me  int64
	own bool
}

// approval reads the request rawID and checks that the caller may approve it: another user's request, or an own
// one while policy.approve_own_request is on; database settings in use; and its mirror still there with its type.
func (o *Ops) approval(ctx context.Context, who service.APICaller, rawID string) (approvalOf, error) {
	r, err := o.findRequest(ctx, who, rawID, false)
	if err != nil {
		return approvalOf{}, err
	}
	me, _, err := o.api.Person(ctx, who)
	if err != nil {
		return approvalOf{}, err
	}
	own, err := o.ownRequest(ctx, r, me)
	if err != nil {
		return approvalOf{}, err
	}
	if own && !o.mayApproveOwn() {
		return approvalOf{}, errOwnRequest
	}
	if err := o.checkWritable(); err != nil {
		return approvalOf{}, err
	}
	t, err := o.liveTarget(r.Mirror, r.Type, r.Package, r.Version)
	return approvalOf{r: r, t: t, me: me, own: own}, err
}

// ownRequest reports whether the request r is one of the user me: asked by me, or with a machine token that me
// created or rotated, whose secret me holds or held.
func (o *Ops) ownRequest(ctx context.Context, r store.ExemptionRequest, me int64) (bool, error) {
	if r.RequesterID == me {
		return true, nil
	}
	id, ok := strings.CutPrefix(r.RequestedBy, "token:")
	if !ok {
		return false, nil
	}
	users, err := o.api.TokenUsers(ctx, id)
	return users[me], err
}

func userActor(id int64) string { return "user:" + strconv.FormatInt(id, 10) }

// liveTarget checks that the mirror of a request still exists with the package type the request was made for.
func (o *Ops) liveTarget(mirror, typ, pkg, version string) (target, error) {
	mc := o.api.Settings().Mirrors[mirror]
	if mc == nil || mc.Type != typ {
		return target{}, service.NewProblem(service.ProblemWrongState, "the mirror of the request no longer "+
			"exists with the package type it was asked for")
	}
	n, key, err := normalize(typ, pkg, version)
	if err != nil {
		return target{}, err
	}
	return target{mirror: mirror, typ: typ, pkg: n, version: version, key: keyOf(mirror, n, key)}, nil
}

// grant adds an exemption for t in the transaction of a change, unless the config file or the database holds an
// active one for the version.
func (o *Ops) grant(ctx context.Context, tx *store.Agreed, t target, e store.Exemption) (store.Exemption, error) {
	for _, f := range fromFile(o.api.Settings(), e.ApprovedAt) {
		if f.key == t.key && f.view.State == StateActive {
			return store.Exemption{}, service.NewProblem(service.ProblemSetInFile, "the config file holds an "+
				"active exemption for this version, and it counts; change the file and reload it")
		}
	}
	if old, ok, err := active(ctx, tx, t, e.ApprovedAt); err != nil || ok {
		if err != nil {
			return store.Exemption{}, err
		}
		return store.Exemption{}, alreadyExempt(old.ID)
	}
	e.Mirror, e.Type, e.Package, e.Version = t.mirror, t.typ, t.pkg, t.version
	return tx.AddExemption(ctx, e)
}

// Grant grants an exemption without a request (createExemption). Nobody else looked at it, so it is an own approval
// of the caller: allowed only while policy.approve_own_request is on, written to the audit log as an own approval,
// and it raises the alert own-approval (docs/concepts/05-roles-and-auth.md). body decodes the request after the
// check of the scope.
func (o *Ops) Grant(ctx context.Context, who service.APICaller, body func(*GrantRequest) error) (ExemptionView,
	error) {
	if err := o.api.Require(who, scopeApprove); err != nil {
		return ExemptionView{}, err
	}
	var req GrantRequest
	if err := body(&req); err != nil {
		return ExemptionView{}, err
	}
	if !o.mayApproveOwn() {
		return ExemptionView{}, service.NewProblem(service.ProblemOwnRequest, "a grant without a request is an own "+
			"approval, and policy.approve_own_request is off; ask for the exemption on the user API instead")
	}
	t, err := o.checkTarget(req.Mirror, req.Package, req.Version, map[string]string{"owner": req.Owner,
		"reason": req.Reason})
	if err != nil {
		return ExemptionView{}, err
	}
	now := o.api.Now()
	d, err := o.decideTarget(ctx, t)
	if err != nil {
		return ExemptionView{}, err
	}
	if err := o.checkExpires(req.Expires, now, cooldownEnd(d)); err != nil {
		return ExemptionView{}, err
	}
	if err := o.checkWritable(); err != nil {
		return ExemptionView{}, err
	}
	me, _, err := o.api.Person(ctx, who)
	if err != nil {
		return ExemptionView{}, err
	}
	var out store.Exemption
	var raised alerts.Change
	err = o.api.Change(ctx, func(tx *store.Agreed) error {
		e, err := o.grant(ctx, tx, t, store.Exemption{Owner: req.Owner, Reason: req.Reason, Expires: req.Expires,
			RequestedBy: userActor(me), ApprovedBy: userActor(me), ApprovedAt: now})
		if err != nil {
			return err
		}
		out = e
		entry, err := o.api.AppendAuditEntry(ctx, tx, who, event(audit.ExemptionGrant, t, req.Reason,
			note("exemption", e.ID), audit.Note{Name: "owner", Value: req.Owner},
			audit.Note{Name: "expires", Value: timeText(req.Expires)}, ownApproval))
		if err == nil {
			raised, err = o.raiseOwnApproval(ctx, tx, entry, t, me)
		}
		return err
	})
	if err != nil {
		return ExemptionView{}, err
	}
	o.logOwnApproval(raised, out.ID, me)
	return exemptionView(out, now), nil
}

// findExemption returns the exemption rawID, from the config file or the database.
func (o *Ops) findExemption(ctx context.Context, rawID string) (ExemptionView, int64, error) {
	id, file, err := parseID(rawID, errNoExemption)
	if err != nil {
		return ExemptionView{}, 0, err
	}
	now := o.api.Now()
	if file {
		for _, f := range fromFile(o.api.Settings(), now) {
			if f.view.ID == rawID {
				return f.view, 0, nil
			}
		}
		return ExemptionView{}, 0, errNoExemption
	}
	e, err := o.api.Store().Exemption(ctx, id)
	if err != nil {
		return ExemptionView{}, 0, o.readFailed("the exemption", errNoExemption, err)
	}
	return exemptionView(e, now), id, nil
}

// GetExemption returns one exemption (getExemption).
func (o *Ops) GetExemption(ctx context.Context, who service.APICaller, rawID string) (ExemptionView, error) {
	if err := o.api.Require(who, scopeSettings, scopeApprove); err != nil {
		return ExemptionView{}, err
	}
	v, _, err := o.findExemption(ctx, rawID)
	return v, err
}

// change runs a change of the exemption rawID of the database: the caller has the scope, sent the ETag the
// exemption has now, and the exemption is not an entry of the config file. fn changes it and writes the entry.
func (o *Ops) change(ctx context.Context, who service.APICaller, rawID string, ifMatch []string,
	fn func(*store.Agreed, store.Exemption) error) error {
	if err := o.api.Require(who, scopeApprove); err != nil {
		return err
	}
	tag, err := service.IfMatch(ifMatch)
	if err != nil {
		return err
	}
	v, id, err := o.findExemption(ctx, rawID)
	if err != nil {
		return err
	}
	if v.Source == SourceFile {
		return errInFile
	}
	if err := o.checkWritable(); err != nil {
		return err
	}
	return o.api.Change(ctx, func(tx *store.Agreed) error {
		e, err := tx.Exemption(ctx, id)
		if err != nil {
			return o.readFailed("the exemption", errNoExemption, err)
		}
		if err := matchTag(exemptionView(e, o.api.Now()).ETag, tag); err != nil {
			return err
		}
		return fn(tx, e)
	})
}

// Shorten moves the expiry of an exemption earlier (shortenExemption). A later expiry is a new decision and gets
// invalid-request. body decodes the merge patch after the check of the scope.
func (o *Ops) Shorten(ctx context.Context, who service.APICaller, rawID string, ifMatch []string,
	body func(expires *time.Time) error) (ExemptionView, error) {
	if err := o.api.Require(who, scopeApprove); err != nil {
		return ExemptionView{}, err
	}
	var expires time.Time
	if err := body(&expires); err != nil {
		return ExemptionView{}, err
	}
	now := o.api.Now()
	// Shorten only moves the expiry earlier, so the caps of the grant hold already.
	if !expires.After(now) {
		return ExemptionView{}, service.Invalid("/expires", "required, after "+timeText(now))
	}
	var out store.Exemption
	err := o.change(ctx, who, rawID, ifMatch, func(tx *store.Agreed, e store.Exemption) error {
		if !expires.Before(e.Expires) {
			return service.Invalid("/expires", "earlier than "+timeText(e.Expires)+" only; a longer exemption "+
				"is a new decision")
		}
		if err := tx.ShortenExemption(ctx, e.ID, expires); err != nil {
			return err
		}
		out, out.Expires = e, expires.UTC().Truncate(time.Microsecond)
		return o.api.AppendAudit(ctx, tx, who, event(audit.ExemptionShorten, targetOf(e), "",
			note("exemption", e.ID), audit.Note{Name: "expires", Value: timeText(expires)},
			audit.Note{Name: "was", Value: timeText(e.Expires)}))
	})
	if err != nil {
		return ExemptionView{}, err
	}
	return exemptionView(out, now), nil
}

// Revoke revokes an exemption (revokeExemption): from the next request the version is decided as if the exemption
// did not exist.
func (o *Ops) Revoke(ctx context.Context, who service.APICaller, rawID string, ifMatch []string) error {
	return o.change(ctx, who, rawID, ifMatch, func(tx *store.Agreed, e store.Exemption) error {
		if err := tx.RemoveExemption(ctx, e.ID); err != nil {
			return err
		}
		return o.api.AppendAudit(ctx, tx, who, event(audit.ExemptionRevoke, targetOf(e), "",
			note("exemption", e.ID)))
	})
}

func targetOf(e store.Exemption) target {
	return target{mirror: e.Mirror, typ: e.Type, pkg: e.Package, version: e.Version}
}

// exemptionFilter holds the query of the list of exemptions.
type exemptionFilter struct {
	mirror, pkg, state, source, sort string
}

func exemptionFilters(q service.Query) (exemptionFilter, error) {
	var f exemptionFilter
	var err error
	if f.mirror, err = q.Text("mirror", 63, service.MirrorNamePattern); err != nil {
		return f, err
	}
	if f.pkg, err = q.Text("package", service.MaxNameFilter, nil); err != nil {
		return f, err
	}
	if f.state, err = q.Enum("state", "", StateActive, StateExpired); err != nil {
		return f, err
	}
	if f.source, err = q.Enum("source", "", SourceFile, SourceDatabase); err != nil {
		return f, err
	}
	f.sort, err = q.Enum("sort", "expires", "expires", "-expires", "created_at", "-created_at")
	return f, err
}

func (f exemptionFilter) keeps(v ExemptionView) bool {
	return service.Keep(f.mirror, v.Mirror) && service.Keep(f.pkg, v.Package) && service.Keep(f.state, v.State) &&
		service.Keep(f.source, v.Source)
}

// ListExemptions returns one page of the exemptions of the config file and the database (listExemptions).
func (o *Ops) ListExemptions(ctx context.Context, who service.APICaller, q service.Query) (
	service.Page[ExemptionView], error) {
	if err := o.api.Require(who, scopeSettings, scopeApprove); err != nil {
		return service.Page[ExemptionView]{}, err
	}
	f, err := exemptionFilters(q)
	if err != nil {
		return service.Page[ExemptionView]{}, err
	}
	page, err := q.Page(service.MaxPageSize, strings.Join([]string{"exemptions", f.mirror, f.pkg, f.state,
		f.source, f.sort}, "|"))
	if err != nil {
		return service.Page[ExemptionView]{}, err
	}
	rows, err := o.api.Store().Exemptions(ctx, "")
	if err != nil {
		return service.Page[ExemptionView]{}, o.api.ReadFailed("the exemptions", err)
	}
	now := o.api.Now()
	views := make([]ExemptionView, 0, len(rows)+len(o.api.Settings().Exemptions))
	for _, fe := range fromFile(o.api.Settings(), now) {
		views = append(views, fe.view)
	}
	for _, e := range rows {
		views = append(views, exemptionView(e, now))
	}
	field, desc := service.SortOf(f.sort)
	var all []service.Sorted[ExemptionView]
	for _, v := range views {
		if !f.keeps(v) {
			continue
		}
		// An exemption of the file has no approval time and sorts first by created_at.
		key := service.SortKey("", v.expires)
		if field == "created_at" {
			key = service.SortKeyNumber(v.approved.UnixMicro())
		}
		all = append(all, service.Sorted[ExemptionView]{Key: key, ID: v.ID, Item: v})
	}
	return service.PageOf(o.api, all, desc, page)
}
