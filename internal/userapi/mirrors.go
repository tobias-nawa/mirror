// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userapi

import (
	"context"
	"net/http"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// The routes of the mirrors as a client sees them and of the client setup. The core holds the views in the form of
// the schema, so a route writes them as they are.

func (a *api) mirrorRoutes() []apihttp.Route {
	return []apihttp.Route{
		a.route(http.MethodGet, "/api/v1/mirrors", "listMirrors", user.MirrorListParams, a.listMirrors),
		a.route(http.MethodGet, "/api/v1/mirrors/{mirror}", "getMirror", nil, a.getMirror),
		a.route(http.MethodGet, "/api/v1/mirrors/{mirror}/client-setup", "getClientSetup", nil, a.clientSetup),
	}
}

// mirrorPageDTO is the schema MirrorPage.
type mirrorPageDTO struct {
	Items []user.MirrorView `json:"items"`
	Next  string            `json:"next_cursor,omitempty"`
}

func (a *api) listMirrors(ctx context.Context, c call) (apihttp.Answer, error) {
	p, err := a.core.ListMirrors(ctx, c.who, c.q)
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK,
		Body: mirrorPageDTO{Items: append([]user.MirrorView{}, p.Items...), Next: p.Next}}, nil
}

func (a *api) getMirror(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.GetMirror(ctx, c.who, c.r.PathValue("mirror"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: v}, nil
}

func (a *api) clientSetup(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.ClientSetup(ctx, c.who, c.r.PathValue("mirror"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: v}, nil
}
