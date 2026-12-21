// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"time"
)

// LoginState is what the core reports about the logins of a port. The login page reads it at every request, so a
// reload or a new user shows at once.
type LoginState struct {
	// SetupDone is false while no user exists: the page shows "Setup not done" and no form.
	SetupDone bool
	// LocalAccounts is auth.local_accounts: the form of the user name and the password.
	LocalAccounts bool
	// BreakGlass is set when the break-glass admin exists. Only the admin port offers its form.
	BreakGlass bool
}

// PlainHTTP names the setting that puts a port in plain HTTP mode on an address that is not loopback, and the file
// that sets it, for the danger line of the login page.
type PlainHTTP struct {
	Key, File string
}

// SiteOptions are what the pages of one web UI need from internal/userweb or internal/adminweb.
type SiteOptions struct {
	// Admin selects the admin web UI: its brand and the break-glass form.
	Admin bool
	// Pages holds the page files of the web UI in the folder PagesDir; Texts the text of each language, the
	// fallback first.
	Pages    fs.FS
	PagesDir string
	Texts    []Text
	// Lang picks the language of a request, and reports whether Accept-Language decided it.
	Lang func(r *http.Request) (string, bool)
	// State reads the login state of the port.
	State func(ctx context.Context) (LoginState, error)
	// Submit is the login of the core: it answers 303 on success and a fixed text on a failure.
	Submit http.Handler
	// Viewer returns the person whose session the session check put into the request.
	Viewer func(r *http.Request) (Viewer, bool)
	// Nav returns the navigation of a role.
	Nav func(role string) []NavItem
	// PlainHTTP is set when the port speaks plain HTTP on an address that is not loopback.
	PlainHTTP *PlainHTTP
	// UserWebURL is user.public_url: the admin login page links to it for an account without an admin role.
	UserWebURL string
	// IdleTimeout and MaxSessionAge are auth.idle_timeout and auth.max_session_age, for "Session ended".
	IdleTimeout, MaxSessionAge time.Duration
	Logger                     *slog.Logger
}

// Site builds the handlers of the login page, of the pages after the login, and of the static files. The caller
// registers them.
type Site struct {
	o      SiteOptions
	r      *Renderer
	static *Static
}

// NewSite parses the templates and reads the static files. A template that does not parse, or a vendored file
// whose hash differs from its pin, is an error, and the web UI does not start.
func NewSite(o SiteOptions) (*Site, error) {
	if o.Lang == nil || o.State == nil || o.Submit == nil || o.Viewer == nil || o.Nav == nil {
		return nil, errors.New("web: the site needs the language, the login state, the login, the viewer, " +
			"and the navigation")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	r, err := NewRenderer(o.Pages, o.PagesDir, o.Texts, o.Logger)
	if err != nil {
		return nil, err
	}
	static, err := NewStatic()
	if err != nil {
		return nil, err
	}
	return &Site{o: o, r: r, static: static}, nil
}

// Static returns the handler of the static files, for the paths under StaticPrefix.
func (s *Site) Static() http.Handler { return s.static }

// Page returns the handler of a page after the login. The caller puts the session check in front of it. data gives
// the content of the page; nil means none.
func (s *Site) Page(name string, data func(r *http.Request) any) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, ok := s.o.Viewer(r)
		if !ok {
			// The session check runs before every page; without a person the route was registered without it.
			s.o.Logger.Error("a web page ran without a session", "page", name)
			Plain(w, http.StatusInternalServerError, "mirror cannot show this page")
			return
		}
		var d any
		if data != nil {
			d = data(r)
		}
		lang, fromHeader := s.o.Lang(r)
		s.r.Render(w, Page{Name: name, Lang: lang, FromHeader: fromHeader, Admin: s.o.Admin, Viewer: &v,
			Nav: s.o.Nav(v.Role), Path: r.URL.Path, Data: d})
	})
}
