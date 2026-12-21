// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
)

// TestLoginState checks the setup, the local accounts, and the break-glass admin as the login page reads them.
func TestLoginState(t *testing.T) {
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	api := webAPI(t, st, m, log)
	user, err := NewWeb(m, WebOptions{Port: auth.UserPort, API: api})
	if err != nil {
		t.Fatal(err)
	}
	admin, err := NewWeb(m, WebOptions{Port: auth.AdminPort, API: api})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if got, err := admin.LoginState(ctx); err != nil || got != (LoginState{LocalAccounts: true}) {
		t.Errorf("without a user: %+v %v", got, err)
	}
	if _, err := m.CreateUser(ctx, operator("root"), auth.NewUser{Name: "admin", Role: auth.Admin,
		Password: testPassword}); err != nil {
		t.Fatal(err)
	}
	want := LoginState{SetupDone: true, LocalAccounts: true}
	if got, err := admin.LoginState(ctx); err != nil || got != want {
		t.Errorf("admin port without the break-glass admin: %+v %v", got, err)
	}
	if _, err := m.CreateBreakGlass(ctx, operator("root")); err != nil {
		t.Fatal(err)
	}
	if got, err := user.LoginState(ctx); err != nil || got != want {
		t.Errorf("user port: %+v %v", got, err)
	}
	want.BreakGlass = true
	if got, err := admin.LoginState(ctx); err != nil || got != want {
		t.Errorf("admin port: %+v %v", got, err)
	}
	_ = st.Close()
	if _, err := admin.LoginState(ctx); err == nil {
		t.Error("admin port with a closed database: no error")
	}
	if _, err := user.LoginState(ctx); err != nil {
		t.Errorf("user port with a closed database, after the setup: %v", err)
	}
}

// TestLoginStateUnreadable checks that a database that cannot be read before the first user is an error.
func TestLoginStateUnreadable(t *testing.T) {
	st, _, _ := openStores(t)
	m, log := accounts(t, st)
	w, err := NewWeb(m, WebOptions{Port: auth.UserPort, API: webAPI(t, st, m, log)})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if _, err := w.LoginState(context.Background()); err == nil {
		t.Error("no error")
	}
}

// TestSessionViewer checks the person that the header of a page shows.
func TestSessionViewer(t *testing.T) {
	ctx := context.Background()
	if _, ok := SessionViewer(ctx); ok {
		t.Error("a context without a session has a viewer")
	}
	p := auth.Person{ID: 7, Name: "carol", Role: auth.Developer}
	got, ok := SessionViewer(context.WithValue(ctx, actorKey{}, auth.PersonActor(p)))
	if !ok || got != (Viewer{Name: "carol", Role: "developer"}) {
		t.Errorf("SessionViewer = %+v %v", got, ok)
	}
	if _, ok := SessionViewer(context.WithValue(ctx, actorKey{}, auth.LocalActor("root"))); ok {
		t.Error("an operator on the host has a viewer")
	}
}
