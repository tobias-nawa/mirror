// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package user

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/mirrors"
)

// The types of the mirrors as a client sees them.
type (
	MirrorView  = mirrors.View
	MirrorPage  = service.Page[mirrors.View]
	ClientSetup = mirrors.ClientSetup
)

// MirrorListParams are the query parameters of listMirrors.
var MirrorListParams = mirrors.ListParams

// ListMirrors returns one page of the mirrors.
func (o *Ops) ListMirrors(ctx context.Context, who Caller, q Query) (MirrorPage, error) {
	return o.mi.List(ctx, who, q)
}

// GetMirror returns one mirror as a client sees it.
func (o *Ops) GetMirror(ctx context.Context, who Caller, name string) (MirrorView, error) {
	return o.mi.Get(ctx, who, name)
}

// ClientSetup returns the address of a mirror and the settings of its client.
func (o *Ops) ClientSetup(ctx context.Context, who Caller, name string) (ClientSetup, error) {
	return o.mi.ClientSetup(ctx, who, name)
}
