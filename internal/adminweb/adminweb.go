// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package adminweb holds the pages of the admin web UI on the admin port (docs/concepts/06-architecture.md). A page
// calls the core through internal/service/admin or internal/service/user and holds no logic; the layout, the login
// page, and the rendering are in internal/web. With admin.web_ui off, cmd/mirror does not call Handler, so no route
// of this package exists.
package adminweb

import (
	"context"
	"embed"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/tobias-nawa/mirror/internal/i18n"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// Sessions is the login, the logout, the session check, and the language choice of the admin port. *user.Web
// implements it.
type Sessions interface {
	TryLogin(w http.ResponseWriter, r *http.Request) user.LoginResult
	StartOIDC(w http.ResponseWriter, r *http.Request) user.LoginResult
	FinishOIDC(w http.ResponseWriter, r *http.Request) user.LoginResult
	Logout() http.Handler
	RequireSession(next http.Handler) http.Handler
	LoginState(ctx context.Context) (user.LoginState, error)
	SetupDone(ctx context.Context) (bool, error)
	SetLanguage(ctx context.Context, choice string) error
}

// Options configure the pages of the admin port.
type Options struct {
	Sessions Sessions
	// Account and Ops are the core of the pages after the login; without them only the dashboard exists.
	Account Account
	Ops     Ops
	Text    *i18n.Catalog
	// Viewer returns the person of the session of a request; nil means user.SessionViewer.
	Viewer func(ctx context.Context) (user.Viewer, bool)
	// Version is the version of mirror, for the dashboard.
	Version string
	// UserWebURL is user.public_url: the login page links to it for an account without an admin role.
	UserWebURL string
	// PlainHTTP is set when the admin port speaks plain HTTP on an address that is not loopback.
	PlainHTTP *web.PlainHTTP
	// IdleTimeout and MaxSessionAge are auth.idle_timeout and auth.max_session_age.
	IdleTimeout, MaxSessionAge time.Duration
	Logger                     *slog.Logger
}

//go:embed pages/*.html
var pageFiles embed.FS

// The navigation of docs/screens/README.md, "Layout": a security admin does not see Users.
var nav = []web.NavItem{
	{Key: "common.nav.dashboard", Path: "/"},
	{Key: "common.nav.mirrors", Path: "/mirrors"},
	{Key: "common.nav.exemptions", Path: "/exemptions"},
	{Key: "common.nav.quarantine", Path: "/quarantine"},
	{Key: "common.nav.audit-log", Path: "/audit-log"},
	{Key: "common.nav.tokens", Path: "/tokens"},
	{Key: "common.nav.storage", Path: "/storage"},
	{Key: "common.nav.users", Path: "/users"},
	{Key: "common.nav.security", Path: "/security"},
}

// navOf returns the navigation of a role. The admin port lets in a security admin and an admin only.
func navOf(role string) []web.NavItem {
	out := make([]web.NavItem, 0, len(nav))
	for _, item := range nav {
		if item.Path == "/users" && role != "admin" {
			continue
		}
		out = append(out, item)
	}
	return out
}

// Dashboard is the content of the start page. It shows only data the core has today.
type Dashboard struct {
	Version string
}

// Handler returns the routes of the admin web UI: the login page, the logout, the static files, and the dashboard.
// Every other path answers 404. Every answer carries the security headers of internal/web.
func Handler(o Options) (http.Handler, error) {
	if o.Sessions == nil || o.Text == nil {
		return nil, errors.New("adminweb: the sessions and the text are missing")
	}
	if o.Viewer == nil {
		o.Viewer = user.SessionViewer
	}
	texts := make([]web.Text, 0, len(i18n.Tags()))
	for _, tag := range i18n.Tags() {
		texts = append(texts, o.Text.In(tag))
	}
	site, err := web.NewSite(web.SiteOptions{Admin: true, Pages: pageFiles, PagesDir: "pages", Texts: texts,
		Lang: lang(o.Viewer), State: state(o.Sessions), SetupDone: o.Sessions.SetupDone, Submit: result(o.Sessions.TryLogin),
		OIDCStart: result(o.Sessions.StartOIDC), OIDCCallback: result(o.Sessions.FinishOIDC),
		Logout: o.Sessions.Logout(), Require: o.Sessions.RequireSession, SetLanguage: setLanguage(o.Sessions),
		LocalPath: user.LocalPath, Viewer: viewer(o.Viewer), Nav: navOf, PlainHTTP: o.PlainHTTP,
		UserWebURL:  o.UserWebURL,
		IdleTimeout: o.IdleTimeout, MaxSessionAge: o.MaxSessionAge, Logger: o.Logger})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	if o.Account != nil && o.Ops != nil {
		pages{site: site, acc: o.Account, ops: o.Ops, version: o.Version, view: o.Viewer}.register(mux)
		return site.Handler(mux), nil
	}
	dashboard := Dashboard{Version: o.Version}
	mux.Handle("GET /{$}", site.Page("dashboard", func(*http.Request) any { return dashboard }))
	return site.Handler(mux), nil
}

// lang picks the language of a page: the choice of the user record of the session, then Accept-Language. The login
// page has no session, so the header decides there.
func lang(view func(ctx context.Context) (user.Viewer, bool)) func(r *http.Request) (string, bool) {
	return func(r *http.Request) (string, bool) {
		stored := ""
		if v, ok := view(r.Context()); ok {
			stored = v.Language
		}
		t, fromHeader := i18n.Choose(stored, r.Header.Get("Accept-Language"))
		return t.String(), fromHeader
	}
}

func state(s Sessions) func(ctx context.Context) (web.LoginState, error) {
	return func(ctx context.Context) (web.LoginState, error) {
		st, err := s.LoginState(ctx)
		return web.LoginState{SetupDone: st.SetupDone, LocalAccounts: st.LocalAccounts, BreakGlass: st.BreakGlass,
			OIDC: st.OIDC}, err
	}
}

// result turns a login step of the core into one of the web UI.
func result(step func(w http.ResponseWriter, r *http.Request) user.LoginResult) func(w http.ResponseWriter,
	r *http.Request) web.LoginResult {
	return func(w http.ResponseWriter, r *http.Request) web.LoginResult {
		res := step(w, r)
		return web.LoginResult{Code: string(res.Code), Status: res.Status, Failures: res.Failures, Wait: res.Wait,
			Next: res.Next, Location: res.Location}
	}
}

func setLanguage(s Sessions) func(r *http.Request, choice string) error {
	return func(r *http.Request, choice string) error { return s.SetLanguage(r.Context(), choice) }
}

func viewer(f func(ctx context.Context) (user.Viewer, bool)) func(r *http.Request) (web.Viewer, bool) {
	return func(r *http.Request) (web.Viewer, bool) {
		v, ok := f(r.Context())
		return web.Viewer{Name: v.Name, Role: v.Role, Language: v.Language}, ok
	}
}
