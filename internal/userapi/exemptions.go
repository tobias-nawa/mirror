// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userapi

import (
	"context"
	"net/http"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// myRequests is the path of the requests for an exemption of the caller.
const myRequests = "/api/v1/me/exemption-requests"

// requestPageDTO is the schema ExemptionRequestPage. The core holds a request in the form of the schema.
type requestPageDTO struct {
	Items []user.RequestView `json:"items"`
	Next  string             `json:"next_cursor,omitempty"`
}

func (a *api) listMyRequests(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListMyRequests(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK,
		Body: requestPageDTO{Items: append([]user.RequestView{}, p.Items...), Next: p.Next}}, nil
}

// askBody is the schema ExemptionRequestCreate. Its fields are those of user.AskRequest, in the same order.
type askBody struct {
	Mirror  string `json:"mirror"`
	Package string `json:"package"`
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

// askForExemption records a request: 201 with Location, ETag, and the request.
func (a *api) askForExemption(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.AskForExemption(ctx, c.who, func(req *user.AskRequest) error {
		var b askBody
		if err := apihttp.ReadJSON(c.r, &b); err != nil {
			return err
		}
		*req = user.AskRequest(b)
		return nil
	})
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusCreated, Body: v, ETag: v.ETag, Location: user.MyRequestPath(v.ID)},
		nil
}

func requestAnswer(v user.RequestView, err error) (apihttp.Answer, error) {
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: v, ETag: v.ETag}, nil
}

func (a *api) getMyRequest(ctx context.Context, c call) (apihttp.Answer, error) {
	return requestAnswer(a.core.GetMyRequest(ctx, c.who, c.r.PathValue("id")))
}

func (a *api) withdrawMyRequest(ctx context.Context, c call) (apihttp.Answer, error) {
	return requestAnswer(a.core.WithdrawMyRequest(ctx, c.who, c.r.PathValue("id"), c.r.Header.Values("If-Match")))
}
