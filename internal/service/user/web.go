// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package user

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service"
)

// The parts of the core that the web UIs mount: the login, the logout, and the session check of one port, the
// login state that the login page shows, and the person of a session. internal/userweb and internal/adminweb name
// them through this package only (docs/concepts/06-architecture.md, "Layer rules").
type (
	Web        = service.Web
	LoginState = service.LoginState
	Viewer     = service.Viewer
)

// SessionViewer returns the person that the session check of a web UI put into ctx.
func SessionViewer(ctx context.Context) (Viewer, bool) { return service.SessionViewer(ctx) }
