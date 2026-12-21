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

// Sessions is the login, the logout, and the session check of the admin port. *user.Web implements it.
type Sessions interface {
	Login() http.Handler
	Logout() http.Handler
	RequireSession(next http.Handler) http.Handler
	LoginState(ctx context.Context) (user.LoginState, error)
}

// Options configure the pages of the admin port.
type Options struct {
	Sessions Sessions
	Text     *i18n.Catalog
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
	site, err := web.NewSite(web.SiteOptions{Admin: true, Pages: pageFiles, PagesDir: "pages",
		Texts: texts, Lang: lang, State: state(o.Sessions),
		Submit: o.Sessions.Login(), Viewer: viewer(o.Viewer), Nav: navOf, PlainHTTP: o.PlainHTTP,
		UserWebURL: o.UserWebURL, IdleTimeout: o.IdleTimeout, MaxSessionAge: o.MaxSessionAge, Logger: o.Logger})
	if err != nil {
		return nil, err
	}
	dashboard := Dashboard{Version: o.Version}
	mux := http.NewServeMux()
	mux.Handle("GET /login", site.LoginPage())
	mux.Handle("POST /login", site.LoginSubmit())
	mux.Handle("POST /logout", o.Sessions.Logout())
	mux.Handle("GET "+web.StaticPrefix, site.Static())
	// TODO(#31): the alerts, requests, blocks, feed, mirrors, and storage lines of the dashboard.
	mux.Handle("GET /{$}", o.Sessions.RequireSession(site.Page("dashboard",
		func(*http.Request) any { return dashboard })))
	mux.Handle("/", http.HandlerFunc(notFound))
	return web.Secure(mux), nil
}

// lang picks the language of a page: the choice of the user record, then Accept-Language.
//
// TODO(#31): pass the field language of the user record once its migration of decision 0067 exists.
func lang(r *http.Request) (string, bool) {
	t, fromHeader := i18n.Choose("", r.Header.Get("Accept-Language"))
	return t.String(), fromHeader
}

func state(s Sessions) func(ctx context.Context) (web.LoginState, error) {
	return func(ctx context.Context) (web.LoginState, error) {
		st, err := s.LoginState(ctx)
		return web.LoginState{SetupDone: st.SetupDone, LocalAccounts: st.LocalAccounts, BreakGlass: st.BreakGlass}, err
	}
}

func viewer(f func(ctx context.Context) (user.Viewer, bool)) func(r *http.Request) (web.Viewer, bool) {
	return func(r *http.Request) (web.Viewer, bool) {
		v, ok := f(r.Context())
		return web.Viewer{Name: v.Name, Role: v.Role}, ok
	}
}

// notFound answers every path that is not a page: docs/screens/README.md, "Navigation map".
func notFound(w http.ResponseWriter, _ *http.Request) {
	web.Plain(w, http.StatusNotFound, "not found")
}
