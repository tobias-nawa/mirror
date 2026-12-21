// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
)

// LoginState is what the login page of a port shows besides the form (docs/screens/login.md).
type LoginState struct {
	// SetupDone is false while no user exists.
	SetupDone bool
	// LocalAccounts is auth.local_accounts in force.
	LocalAccounts bool
	// BreakGlass is set on the admin port when the break-glass admin exists; the user port never offers its form.
	BreakGlass bool
}

// LoginState reads the login state of the port. It needs no session: the login page shows it to everyone, and it
// names no account but the break-glass admin, whose name is fixed. An error means the database could not be read.
func (w *Web) LoginState(ctx context.Context) (LoginState, error) {
	st := LoginState{LocalAccounts: w.api.settings.Load().Auth.LocalAccounts}
	if !w.api.hasUsers.Load() {
		users, err := w.api.st.Users(ctx)
		if err != nil {
			return LoginState{}, fmt.Errorf("service: the login state: %w", err)
		}
		if len(users) == 0 {
			return st, nil
		}
		// A user is never removed while it is the last admin, so the setup stays done.
		w.api.hasUsers.Store(true)
	}
	st.SetupDone = true
	if w.port != auth.AdminPort {
		return st, nil
	}
	u, err := w.api.st.UserByName(ctx, auth.BreakGlassName)
	switch {
	case err == nil:
		st.BreakGlass = u.Kind == store.UserBreakGlass
	case !errors.Is(err, store.ErrNotFound):
		return LoginState{}, fmt.Errorf("service: the login state: %w", err)
	}
	return st, nil
}

// Viewer is the person of a web UI session, as the header of a page shows it.
type Viewer struct {
	Name, Role string
}

// SessionViewer returns the person that RequireSession checked for the request of ctx.
func SessionViewer(ctx context.Context) (Viewer, bool) {
	a, ok := SessionActor(ctx)
	if !ok {
		return Viewer{}, false
	}
	p, ok := a.Person()
	if !ok {
		return Viewer{}, false
	}
	return Viewer{Name: p.Name, Role: string(p.Role)}, true
}
