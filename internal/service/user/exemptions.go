// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package user

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/exemptions"
)

// The types of the requests for an exemption.
type (
	RequestView = exemptions.RequestView
	AskRequest  = exemptions.AskRequest
	RequestPage = service.Page[exemptions.RequestView]
)

// MyRequestParams are the query parameters of listMyExemptionRequests.
var MyRequestParams = exemptions.MyRequestParams

// MyRequestPath is the path of a request of the caller.
func MyRequestPath(id string) string { return exemptions.MyRequestPath(id) }

// ListMyRequests returns one page of the requests of the caller.
func (o *Ops) ListMyRequests(ctx context.Context, who Caller, q Query) (RequestPage, error) {
	return o.ex.ListMine(ctx, who, q)
}

// AskForExemption records a request of the caller; body decodes it after the check of the scope.
func (o *Ops) AskForExemption(ctx context.Context, who Caller, body func(*AskRequest) error) (RequestView, error) {
	return o.ex.Ask(ctx, who, body)
}

// GetMyRequest returns one request of the caller.
func (o *Ops) GetMyRequest(ctx context.Context, who Caller, id string) (RequestView, error) {
	return o.ex.GetMine(ctx, who, id)
}

// WithdrawMyRequest withdraws an open request of the caller; ifMatch are the If-Match headers of the request.
func (o *Ops) WithdrawMyRequest(ctx context.Context, who Caller, id string, ifMatch []string) (RequestView, error) {
	return o.ex.Withdraw(ctx, who, id, ifMatch)
}
