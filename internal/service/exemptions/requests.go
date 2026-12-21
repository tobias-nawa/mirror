// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package exemptions

import (
	"context"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// AskRequest is the body of createMyExemptionRequest as the client sent it.
type AskRequest struct {
	Mirror, Package, Version, Reason string
}

// MyRequestParams and RequestParams are the query parameters of listMyExemptionRequests and
// listExemptionRequests.
var (
	MyRequestParams = []string{"state", "sort", "limit", "cursor"}
	RequestParams   = []string{"state", "mirror", "package", "requester", "sort", "limit", "cursor"}
)

var errNoRequest = service.NewProblem(service.ProblemNotFound, "no request has this id; list the requests for "+
	"their ids")

// Ask records a request for an exemption of the caller (createMyExemptionRequest). It lets nothing through. The
// version must be blocked now with a code an exemption lifts; the request keeps that code and the end of the
// cooldown, after which it reads as closed. body decodes the request after the check of the scope.
func (o *Ops) Ask(ctx context.Context, who service.APICaller, body func(*AskRequest) error) (RequestView, error) {
	if err := o.api.Require(who, scopeRequest); err != nil {
		return RequestView{}, err
	}
	var req AskRequest
	if err := body(&req); err != nil {
		return RequestView{}, err
	}
	t, err := o.checkTarget(req.Mirror, req.Package, req.Version, map[string]string{"reason": req.Reason})
	if err != nil {
		return RequestView{}, err
	}
	d, err := o.decideTarget(ctx, t)
	if err != nil {
		return RequestView{}, err
	}
	if err := exemptable(d); err != nil {
		return RequestView{}, err
	}
	requester, _, err := o.api.Person(ctx, who)
	if err != nil {
		return RequestView{}, err
	}
	row := store.ExemptionRequest{Mirror: t.mirror, Type: t.typ, Package: t.pkg, Version: t.version,
		Reason: req.Reason, RequesterID: requester, RequestedBy: audit.Token(who.TokenID()).String(),
		BlockCode: string(d.Code), CreatedAt: o.api.Now()}
	row.BlockUntil = cooldownEnd(d)
	// The names are read before the change: a read after the commit could fail and answer internal for a request
	// that is stored.
	names, err := o.api.UserNames(ctx)
	if err != nil {
		return RequestView{}, err
	}
	err = o.api.Change(ctx, func(tx *store.Agreed) error {
		ev := event(audit.ExemptionAsk, t, req.Reason)
		closed, err := closeEnded(ctx, tx, row)
		if err != nil {
			return err
		}
		if closed != 0 {
			ev.Notes = append(ev.Notes, note("closed", closed))
		}
		if row, err = tx.AddExemptionRequest(ctx, row); err != nil {
			return err
		}
		ev.Notes, ev.Code = append(ev.Notes, note("request", row.ID)), row.BlockCode
		return o.api.AppendAudit(ctx, tx, who, ev)
	})
	if err != nil {
		return RequestView{}, err
	}
	return requestView(row, names, o.api.Now()), nil
}

// closeEnded looks for the open request of the user of r for its version. One whose block ended reads as closed
// and no longer counts: it is stored as closed by system, and closeEnded returns its id. One that is still open
// gets already-exists.
func closeEnded(ctx context.Context, tx *store.Agreed, r store.ExemptionRequest) (int64, error) {
	open, ok, err := tx.OpenExemptionRequest(ctx, r.RequesterID, r.Mirror, r.Package, r.Version)
	if err != nil || !ok {
		return 0, err
	}
	if requestState(open, r.CreatedAt) != StateClosed {
		return 0, &service.Problem{Code: service.ProblemAlreadyExists,
			Existing: MyRequestPath(strconv.FormatInt(open.ID, 10)),
			Detail:   "you asked for this version already; read the request at the path in existing"}
	}
	open.State, open.DecidedBy, open.DecidedAt = store.RequestClosed, "system", open.BlockUntil
	return open.ID, tx.DecideExemptionRequest(ctx, open)
}

// requestView is r as the API shows it now, with the names of its users.
func (o *Ops) requestView(ctx context.Context, r store.ExemptionRequest) (RequestView, error) {
	names, err := o.api.UserNames(ctx)
	if err != nil {
		return RequestView{}, err
	}
	return requestView(r, names, o.api.Now()), nil
}

// findRequest returns the request rawID; mine limits it to the requests of the caller, and a request of another
// user is then not found.
func (o *Ops) findRequest(ctx context.Context, who service.APICaller, rawID string, mine bool) (
	store.ExemptionRequest, error) {
	id, file, err := parseID(rawID, errNoRequest)
	if err != nil {
		return store.ExemptionRequest{}, err
	}
	if file {
		return store.ExemptionRequest{}, errNoRequest
	}
	r, err := o.api.Store().ExemptionRequest(ctx, id)
	if err != nil {
		return store.ExemptionRequest{}, o.readFailed("the request", errNoRequest, err)
	}
	if mine {
		m, err := o.mineOf(ctx, who)
		if err != nil {
			return store.ExemptionRequest{}, err
		}
		if !m.has(r) {
			return store.ExemptionRequest{}, errNoRequest
		}
	}
	return r, nil
}

// mine says which requests are the caller's: those of its user for a personal token; for a machine token only
// those it made itself, since the other machine tokens of its creator belong to other jobs.
type mine struct {
	user  int64
	token string
}

func (o *Ops) mineOf(ctx context.Context, who service.APICaller) (mine, error) {
	me, _, err := o.api.Person(ctx, who)
	return mine{user: me, token: o.api.MachineToken(who)}, err
}

func (m mine) has(r store.ExemptionRequest) bool {
	if m.token != "" {
		return r.RequestedBy == m.token
	}
	return r.RequesterID == m.user
}

// GetMine returns one request of the caller (getMyExemptionRequest).
func (o *Ops) GetMine(ctx context.Context, who service.APICaller, rawID string) (RequestView, error) {
	if err := o.api.Require(who, scopeRequest); err != nil {
		return RequestView{}, err
	}
	r, err := o.findRequest(ctx, who, rawID, true)
	if err != nil {
		return RequestView{}, err
	}
	return o.requestView(ctx, r)
}

// GetRequest returns one request of any user (getExemptionRequest).
func (o *Ops) GetRequest(ctx context.Context, who service.APICaller, rawID string) (RequestView, error) {
	if err := o.api.Require(who, scopeApprove); err != nil {
		return RequestView{}, err
	}
	r, err := o.findRequest(ctx, who, rawID, false)
	if err != nil {
		return RequestView{}, err
	}
	return o.requestView(ctx, r)
}

// Withdraw withdraws an open request of the caller (withdrawMyExemptionRequest); ifMatch are the If-Match headers.
func (o *Ops) Withdraw(ctx context.Context, who service.APICaller, rawID string, ifMatch []string) (RequestView,
	error) {
	if err := o.api.Require(who, scopeRequest); err != nil {
		return RequestView{}, err
	}
	tag, err := service.IfMatch(ifMatch)
	if err != nil {
		return RequestView{}, err
	}
	r, err := o.findRequest(ctx, who, rawID, true)
	if err != nil {
		return RequestView{}, err
	}
	return o.decide(ctx, who, r.ID, tag, func(tx *store.Agreed, r *store.ExemptionRequest, t target) error {
		r.State, r.DecidedBy = store.RequestWithdrawn, "user:"+strconv.FormatInt(r.RequesterID, 10)
		return o.api.AppendAudit(ctx, tx, who, event(audit.ExemptionWithdraw, t, "", note("request", r.ID)))
	})
}

// Reject rejects an open request with a reason (rejectExemptionRequest). body decodes the reason after the check of
// the scope.
func (o *Ops) Reject(ctx context.Context, who service.APICaller, rawID string, ifMatch []string,
	body func(reason *string) error) (RequestView, error) {
	if err := o.api.Require(who, scopeApprove); err != nil {
		return RequestView{}, err
	}
	var reason string
	if err := body(&reason); err != nil {
		return RequestView{}, err
	}
	tag, err := service.IfMatch(ifMatch)
	if err != nil {
		return RequestView{}, err
	}
	if err := checkTexts(map[string]string{"reason": reason}); err != nil {
		return RequestView{}, err
	}
	r, err := o.findRequest(ctx, who, rawID, false)
	if err != nil {
		return RequestView{}, err
	}
	me, _, err := o.api.Person(ctx, who)
	if err != nil {
		return RequestView{}, err
	}
	return o.decide(ctx, who, r.ID, tag, func(tx *store.Agreed, r *store.ExemptionRequest, t target) error {
		r.State, r.DecidedBy, r.RejectionReason = store.RequestRejected, "user:"+strconv.FormatInt(me, 10), reason
		return o.api.AppendAudit(ctx, tx, who, event(audit.ExemptionReject, t, reason, note("request", r.ID)))
	})
}

// decide runs one decision of the open request id in a transaction: the request must be open and unchanged since
// the client read it, and fn sets the decision and writes the audit log entry. The answer is built from the data
// of the transaction: a read after the commit could fail and answer internal for a decision that is stored.
func (o *Ops) decide(ctx context.Context, who service.APICaller, id int64, tag string,
	fn func(*store.Agreed, *store.ExemptionRequest, target) error) (RequestView, error) {
	var out store.ExemptionRequest
	now := o.api.Now()
	names, err := o.api.UserNames(ctx)
	if err != nil {
		return RequestView{}, err
	}
	err = o.api.Change(ctx, func(tx *store.Agreed) error {
		r, err := tx.ExemptionRequest(ctx, id)
		if err != nil {
			return o.readFailed("the request", errNoRequest, err)
		}
		v := requestView(r, names, now)
		if err := matchTag(v.ETag, tag); err != nil {
			return err
		}
		if err := notOpen(r, v); err != nil {
			return err
		}
		r.DecidedAt = now
		if err := fn(tx, &r, target{mirror: r.Mirror, typ: r.Type, pkg: r.Package, version: r.Version}); err != nil {
			return err
		}
		out = r
		return tx.DecideExemptionRequest(ctx, r)
	})
	if err != nil {
		return RequestView{}, err
	}
	return requestView(out, names, now), nil
}

// notOpen returns wrong-state for a request that is decided, withdrawn, or closed.
func notOpen(r store.ExemptionRequest, v RequestView) error {
	switch v.State {
	case StateOpen:
		return nil
	case StateClosed:
		return service.NewProblem(service.ProblemWrongState, "the request is closed: the cooldown of the version "+
			"ended at "+timeText(r.BlockUntil)+" without a decision")
	case StateWithdrawn:
		return service.NewProblem(service.ProblemWrongState, "the request was withdrawn at "+v.DecidedAt)
	}
	by := v.DecidedBy
	if by == "" {
		by = "another user"
	}
	return service.NewProblem(service.ProblemWrongState, "the request was decided by "+by+" at "+v.DecidedAt)
}

// requestFilter holds the query of a list of requests.
type requestFilter struct {
	state, mirror, pkg, requester, sort string
}

func requestFilters(q service.Query, admin bool) (requestFilter, error) {
	var f requestFilter
	var err error
	if f.state, err = q.Enum("state", "", StateOpen, StateApproved, StateRejected, StateWithdrawn,
		StateClosed); err != nil {
		return f, err
	}
	if !admin {
		f.sort, err = q.Enum("sort", "-created_at", "created_at", "-created_at")
		return f, err
	}
	if f.mirror, err = q.Text("mirror", 63, service.MirrorNamePattern); err != nil {
		return f, err
	}
	if f.pkg, err = q.Text("package", service.MaxNameFilter, nil); err != nil {
		return f, err
	}
	if f.requester, err = q.Text("requester", 64, nil); err != nil {
		return f, err
	}
	f.sort, err = q.Enum("sort", "state", "state", "created_at", "-created_at")
	return f, err
}

func (f requestFilter) keeps(v RequestView) bool {
	return service.Keep(f.state, v.State) && service.Keep(f.mirror, v.Mirror) && service.Keep(f.pkg, v.Package) &&
		service.Keep(f.requester, v.Requester)
}

// ListMine returns one page of the requests of the caller (listMyExemptionRequests).
func (o *Ops) ListMine(ctx context.Context, who service.APICaller, q service.Query) (service.Page[RequestView],
	error) {
	if err := o.api.Require(who, scopeRequest); err != nil {
		return service.Page[RequestView]{}, err
	}
	m, err := o.mineOf(ctx, who)
	if err != nil {
		return service.Page[RequestView]{}, err
	}
	return o.listRequests(ctx, q, m, false)
}

// ListRequests returns one page of the requests of every user, open ones first (listExemptionRequests).
func (o *Ops) ListRequests(ctx context.Context, who service.APICaller, q service.Query) (
	service.Page[RequestView], error) {
	if err := o.api.Require(who, scopeApprove); err != nil {
		return service.Page[RequestView]{}, err
	}
	return o.listRequests(ctx, q, mine{}, true)
}

// listRequests lists the requests of m, or of every user when m is zero.
func (o *Ops) listRequests(ctx context.Context, q service.Query, m mine, admin bool) (
	service.Page[RequestView], error) {
	f, err := requestFilters(q, admin)
	if err != nil {
		return service.Page[RequestView]{}, err
	}
	binding := strings.Join([]string{"requests", strconv.FormatInt(m.user, 10), m.token, f.state, f.mirror, f.pkg,
		f.requester, f.sort}, "|")
	page, err := q.Page(service.MaxPageSize, binding)
	if err != nil {
		return service.Page[RequestView]{}, err
	}
	rows, err := o.api.Store().ExemptionRequests(ctx, m.user)
	if err != nil {
		return service.Page[RequestView]{}, o.api.ReadFailed("the requests", err)
	}
	names, err := o.api.UserNames(ctx)
	if err != nil {
		return service.Page[RequestView]{}, err
	}
	now := o.api.Now()
	field, desc := service.SortOf(f.sort)
	var all []service.Sorted[RequestView]
	for _, r := range rows {
		v := requestView(r, names, now)
		if m.token != "" && r.RequestedBy != m.token || !f.keeps(v) {
			continue
		}
		key := service.SortKey("", r.CreatedAt)
		if field == "state" {
			key = stateRank(v.State) + key
		}
		all = append(all, service.Sorted[RequestView]{Key: key, ID: service.SortKeyNumber(r.ID),
			Item: v})
	}
	return service.PageOf(o.api, all, desc, page)
}

// stateRank puts open requests first in the sort by state.
func stateRank(state string) string {
	if state == StateOpen {
		return "0"
	}
	return "1"
}
