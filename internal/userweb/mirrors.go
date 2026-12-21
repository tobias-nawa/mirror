// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userweb

import (
	"context"
	"net/http"

	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// Mirrors are the operations of the mirror pages of the user port: read only (docs/screens/mirrors-list.md,
// docs/screens/mirror-detail.md, docs/screens/client-setup.md). *user.Ops implements them.
type Mirrors interface {
	ListMirrors(ctx context.Context, who user.Caller, q user.Query) (user.MirrorPage, error)
	GetMirror(ctx context.Context, who user.Caller, name string) (user.MirrorView, error)
	ClientSetup(ctx context.Context, who user.Caller, name string) (user.ClientSetup, error)
	CACertificate(ctx context.Context) ([]byte, error)
}

type mirrorPages struct {
	site *web.Site
	acc  Account
	ops  Mirrors
}

// register registers mirrors-list and client-setup.
func (p mirrorPages) register(mux *http.ServeMux) {
	p.registerDetail(mux)
}
