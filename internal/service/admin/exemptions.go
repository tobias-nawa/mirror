// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package admin

import (
	"context"
	"time"

	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/exemptions"
)

// The types of exemptions and the requests for them.
type (
	RequestView   = exemptions.RequestView
	RequestPage   = service.Page[exemptions.RequestView]
	ExemptionView = exemptions.ExemptionView
	ExemptionPage = service.Page[exemptions.ExemptionView]
	GrantRequest  = exemptions.GrantRequest
)

// The query parameters of listExemptionRequests and listExemptions.
var (
	RequestParams   = exemptions.RequestParams
	ExemptionParams = exemptions.ExemptionParams
)

// ExemptionPath is the path of an exemption.
func ExemptionPath(id string) string { return exemptions.ExemptionPath(id) }

// ListRequests returns one page of the requests of every user.
func (o *Ops) ListRequests(ctx context.Context, who Caller, q Query) (RequestPage, error) {
	return o.ex.ListRequests(ctx, who, q)
}

// GetRequest returns one request.
func (o *Ops) GetRequest(ctx context.Context, who Caller, id string) (RequestView, error) {
	return o.ex.GetRequest(ctx, who, id)
}

// ApproveRequest approves a request with an expiry; body decodes the expiry after the check of the scope.
func (o *Ops) ApproveRequest(ctx context.Context, who Caller, id string, ifMatch []string,
	body func(*time.Time) error) (RequestView, error) {
	return o.ex.Approve(ctx, who, id, ifMatch, body)
}

// RejectRequest rejects a request with a reason; body decodes the reason after the check of the scope.
func (o *Ops) RejectRequest(ctx context.Context, who Caller, id string, ifMatch []string,
	body func(*string) error) (RequestView, error) {
	return o.ex.Reject(ctx, who, id, ifMatch, body)
}

// ListExemptions returns one page of the exemptions of the config file and the database.
func (o *Ops) ListExemptions(ctx context.Context, who Caller, q Query) (ExemptionPage, error) {
	return o.ex.ListExemptions(ctx, who, q)
}

// GetExemption returns one exemption.
func (o *Ops) GetExemption(ctx context.Context, who Caller, id string) (ExemptionView, error) {
	return o.ex.GetExemption(ctx, who, id)
}

// GrantExemption grants an exemption without a request; body decodes it after the check of the scope.
func (o *Ops) GrantExemption(ctx context.Context, who Caller, body func(*GrantRequest) error) (ExemptionView,
	error) {
	return o.ex.Grant(ctx, who, body)
}

// ShortenExemption moves the expiry of an exemption earlier; body decodes it after the check of the scope.
func (o *Ops) ShortenExemption(ctx context.Context, who Caller, id string, ifMatch []string,
	body func(*time.Time) error) (ExemptionView, error) {
	return o.ex.Shorten(ctx, who, id, ifMatch, body)
}

// RevokeExemption revokes an exemption; ifMatch are the If-Match headers of the request.
func (o *Ops) RevokeExemption(ctx context.Context, who Caller, id string, ifMatch []string) error {
	return o.ex.Revoke(ctx, who, id, ifMatch)
}
