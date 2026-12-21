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
	// OIDC is set when the port offers the OIDC login: the button of the login page.
	OIDC bool
}

// PlainHTTP names the setting that puts a port in plain HTTP mode on an address that is not loopback, and the file
// that sets it, for the danger line of the login page.
type PlainHTTP struct {
	Key, File string
}

// SiteOptions are what the pages of one web UI need from internal/userweb or internal/adminweb.
type SiteOptions struct {
	// Admin selects the admin web UI: its brand, the break-glass form, and the setup gate.
	Admin bool
	// Pages holds the page files of the web UI in the folder PagesDir; Texts the text of each language, the
	// fallback first.
	Pages    fs.FS
	PagesDir string
	Texts    []Text
	// Lang picks the language of a request, and reports whether Accept-Language decided it.
	Lang func(r *http.Request) (string, bool)
	// State reads the login state of the port; SetupDone only whether a user exists.
	State     func(ctx context.Context) (LoginState, error)
	SetupDone func(ctx context.Context) (bool, error)
	// Submit is the login of the core: it sets the session cookie and Retry-After and writes no body.
	Submit func(w http.ResponseWriter, r *http.Request) LoginResult
	// OIDCStart and OIDCCallback are the two steps of the OIDC login of the core, which write no body: the start
	// returns LoginRedirect with the address of the provider, the callback a result like Submit. Nil leaves the
	// routes out.
	OIDCStart, OIDCCallback func(w http.ResponseWriter, r *http.Request) LoginResult
	// Logout is the logout of the core; Require the session check of the core in front of a page.
	Logout  http.Handler
	Require func(next http.Handler) http.Handler
	// SetLanguage stores the language choice of the person of the session of r.
	SetLanguage func(r *http.Request, choice string) error
	// LocalPath is the rule of the core for a path that the browser goes back to.
	LocalPath func(p string) (string, bool)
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
	o         SiteOptions
	r         *Renderer
	static    *Static
	languages []Language
}

// NewSite parses the templates and reads the static files. A template that does not parse, or a vendored file
// whose hash differs from its pin, is an error, and the web UI does not start.
func NewSite(o SiteOptions) (*Site, error) {
	if o.Lang == nil || o.State == nil || o.SetupDone == nil || o.Submit == nil || o.Logout == nil ||
		o.Require == nil || o.SetLanguage == nil || o.LocalPath == nil || o.Viewer == nil || o.Nav == nil {
		return nil, errors.New("web: the site needs every function of the core")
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
	langs := make([]Language, 0, len(o.Texts))
	for _, tx := range o.Texts {
		langs = append(langs, Language{Tag: tx.Lang(), Name: tx.Name()})
	}
	return &Site{o: o, r: r, static: static, languages: langs}, nil
}

// Handler registers the routes that both web UIs share on mux: the login page, the login, the logout, the static
// files, and the language choice; every path without a route answers 404 (docs/screens/README.md, "Navigation
// map"). The caller registers its pages first. Every answer carries the security headers, and on the admin port a
// path goes to the setup page while no user exists.
func (s *Site) Handler(mux *http.ServeMux) http.Handler {
	mux.Handle("GET "+LoginPath, s.LoginPage())
	mux.Handle("POST "+LoginPath, s.LoginSubmit())
	mux.Handle("POST /logout", s.o.Logout)
	if s.o.OIDCStart != nil && s.o.OIDCCallback != nil {
		mux.Handle("POST "+OIDCStartPath, s.oidcStep(s.o.OIDCStart))
		mux.Handle("GET "+OIDCCallbackPath, s.oidcStep(s.o.OIDCCallback))
	}
	mux.Handle("GET "+StaticPrefix, s.static)
	mux.Handle("POST "+LanguagePath, s.o.Require(s.language()))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		Plain(w, http.StatusNotFound, "not found")
	}))
	return Secure(s.setupGate(mux))
}

// Static returns the handler of the static files, for the paths under StaticPrefix.
func (s *Site) Static() http.Handler { return s.static }

// Page returns the handler of a page after the login, behind the session check. data gives the content of the
// page; nil means none.
func (s *Site) Page(name string, data func(r *http.Request) any) http.Handler {
	return s.o.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var d any
		if data != nil {
			d = data(r)
		}
		s.render(w, r, Page{Name: name, Path: r.URL.Path, Data: d})
	}))
}

// render writes page p after the login, given its name, status, path, and data, with the header, the menu, and
// the navigation of the person of r.
func (s *Site) render(w http.ResponseWriter, r *http.Request, p Page) {
	v, ok := s.o.Viewer(r)
	if !ok {
		// The session check runs before every page; without a person the session check let a request through.
		s.o.Logger.Error("a web page ran without a session", "page", p.Name)
		Plain(w, http.StatusInternalServerError, "mirror cannot show this page")
		return
	}
	p.Lang, p.FromHeader = s.o.Lang(r)
	p.Admin, p.Viewer, p.Nav, p.Languages = s.o.Admin, &v, s.o.Nav(v.Role), s.languages
	s.r.Render(w, p)
}
