// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"net/http"
	"time"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// The routes of the requests for an exemption and of the exemptions. The core holds the views in the form of the
// schema, so a route writes them as they are.

func (a *api) exemptionRoutes() []apihttp.Route {
	const requests, exemptions = "/api/v1/exemption-requests", "/api/v1/exemptions"
	return []apihttp.Route{
		a.route(http.MethodGet, requests, "listExemptionRequests", admin.RequestParams, a.listRequests),
		a.route(http.MethodGet, requests+"/{id}", "getExemptionRequest", nil, a.getRequest),
		a.route(http.MethodPost, requests+"/{id}/approve", "approveExemptionRequest", nil, a.approveRequest),
		a.route(http.MethodPost, requests+"/{id}/reject", "rejectExemptionRequest", nil, a.rejectRequest),
		a.route(http.MethodGet, exemptions, "listExemptions", admin.ExemptionParams, a.listExemptions),
		a.route(http.MethodPost, exemptions, "createExemption", nil, a.createExemption),
		a.route(http.MethodGet, exemptions+"/{id}", "getExemption", nil, a.getExemption),
		a.route(http.MethodPatch, exemptions+"/{id}", "shortenExemption", nil, a.shortenExemption),
		a.route(http.MethodDelete, exemptions+"/{id}", "revokeExemption", nil, a.revokeExemption),
	}
}

// requestPageDTO is the schema ExemptionRequestPage.
type requestPageDTO struct {
	Items []admin.RequestView `json:"items"`
	Next  string              `json:"next_cursor,omitempty"`
}

// exemptionPageDTO is the schema ExemptionPage.
type exemptionPageDTO struct {
	Items []admin.ExemptionView `json:"items"`
	Next  string                `json:"next_cursor,omitempty"`
}

func (a *api) listRequests(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListRequests(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return ok(requestPageDTO{Items: append([]admin.RequestView{}, p.Items...), Next: p.Next})
}

func requestAnswer(v admin.RequestView, err error) (apihttp.Answer, error) {
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: v, ETag: v.ETag}, nil
}

func (a *api) getRequest(ctx context.Context, c call) (apihttp.Answer, error) {
	return requestAnswer(a.core.GetRequest(ctx, c.who, c.r.PathValue("id")))
}

// expiresBody is the schema Approval and the schema ExemptionPatch.
type expiresBody struct {
	Expires string `json:"expires"`
}

// readExpires decodes a body with the one member expires, with read.
func readExpires(r *http.Request, read func(*http.Request, any) error) func(*time.Time) error {
	return func(t *time.Time) error {
		var b expiresBody
		if err := read(r, &b); err != nil {
			return err
		}
		var err error
		*t, err = apihttp.BodyTime("/expires", b.Expires)
		return err
	}
}

func (a *api) approveRequest(ctx context.Context, c call) (apihttp.Answer, error) {
	return requestAnswer(a.core.ApproveRequest(ctx, c.who, c.r.PathValue("id"), c.r.Header.Values("If-Match"),
		readExpires(c.r, apihttp.ReadJSON)))
}

// rejectionBody is the schema Rejection.
type rejectionBody struct {
	Reason string `json:"reason"`
}

func (a *api) rejectRequest(ctx context.Context, c call) (apihttp.Answer, error) {
	return requestAnswer(a.core.RejectRequest(ctx, c.who, c.r.PathValue("id"), c.r.Header.Values("If-Match"),
		func(reason *string) error {
			var b rejectionBody
			if err := apihttp.ReadJSON(c.r, &b); err != nil {
				return err
			}
			*reason = b.Reason
			return nil
		}))
}

func (a *api) listExemptions(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListExemptions(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return ok(exemptionPageDTO{Items: append([]admin.ExemptionView{}, p.Items...), Next: p.Next})
}

func exemptionAnswer(v admin.ExemptionView, err error) (apihttp.Answer, error) {
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: v, ETag: v.ETag}, nil
}

func (a *api) getExemption(ctx context.Context, c call) (apihttp.Answer, error) {
	return exemptionAnswer(a.core.GetExemption(ctx, c.who, c.r.PathValue("id")))
}

// grantBody is the schema ExemptionCreate.
type grantBody struct {
	Mirror  string `json:"mirror"`
	Package string `json:"package"`
	Version string `json:"version"`
	Owner   string `json:"owner"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
}

// createExemption grants an exemption without a request: 201 with Location, ETag, and the exemption.
func (a *api) createExemption(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.GrantExemption(ctx, c.who, func(req *admin.GrantRequest) error {
		var b grantBody
		if err := apihttp.ReadJSON(c.r, &b); err != nil {
			return err
		}
		t, err := apihttp.BodyTime("/expires", b.Expires)
		*req = admin.GrantRequest{Mirror: b.Mirror, Package: b.Package, Version: b.Version, Owner: b.Owner,
			Reason: b.Reason, Expires: t}
		return err
	})
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusCreated, Body: v, ETag: v.ETag, Location: admin.ExemptionPath(v.ID)},
		nil
}

func (a *api) shortenExemption(ctx context.Context, c call) (apihttp.Answer, error) {
	return exemptionAnswer(a.core.ShortenExemption(ctx, c.who, c.r.PathValue("id"), c.r.Header.Values("If-Match"),
		readExpires(c.r, apihttp.ReadMergePatch)))
}

func (a *api) revokeExemption(ctx context.Context, c call) (apihttp.Answer, error) {
	if err := a.core.RevokeExemption(ctx, c.who, c.r.PathValue("id"), c.r.Header.Values("If-Match")); err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusNoContent}, nil
}
