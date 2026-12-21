// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// LoginPath is the path of the login page of both web UIs.
const LoginPath = "/login"

// LoginResult is how a login of the core ended. Code is one of the Login* codes.
type LoginResult struct {
	Code   string
	Status int
	// Failures and Wait are set for LoginWait.
	Failures int
	Wait     time.Duration
	// Next is the path that the browser goes to after a login.
	Next string
	// Location is the address of the provider for LoginRedirect.
	Location string
}

// The codes of a login of the core. A test at internal/ checks them against internal/service/user.
const (
	LoginOK             = "ok"
	LoginWrong          = "wrong"
	LoginWait           = "wait"
	LoginNoAdminRole    = "no-admin-role"
	LoginUnknownRole    = "unknown-role"
	LoginAddressLocked  = "address-locked"
	LoginUnavailable    = "unavailable"
	LoginFormUnreadable = "form-unreadable"
	LoginToken          = "token"
	LoginRedirect       = "redirect"
	LoginOIDCOff        = "oidc-off"
	LoginOIDCOnly       = "oidc-only"
	LoginOIDCNoAnswer   = "oidc-no-answer"
	LoginOIDCNoRole     = "oidc-no-role"
	LoginOIDCExpired    = "oidc-expired"
	LoginOIDCRefused    = "oidc-refused"
)

// The paths of the OIDC login. A test at internal/ checks them against internal/service/user.
const (
	OIDCStartPath    = "/login/oidc"
	OIDCCallbackPath = "/login/oidc/callback"
)

// loginFailure is the line and the status of a login that failed.
type loginFailure struct {
	key    string
	status int
}

// loginFailures map each code of a failed login to its line on the login page.
var loginFailures = map[string]loginFailure{
	LoginWrong:          {"login.wrong", http.StatusUnauthorized},
	LoginWait:           {"login.wait", http.StatusTooManyRequests},
	LoginNoAdminRole:    {"login.no-admin-role", http.StatusForbidden},
	LoginUnknownRole:    {"login.unknown-role", http.StatusForbidden},
	LoginAddressLocked:  {"login.address-locked", http.StatusTooManyRequests},
	LoginUnavailable:    {"login.unavailable", http.StatusServiceUnavailable},
	LoginFormUnreadable: {"login.form-unreadable", http.StatusBadRequest},
	LoginOIDCOnly:       {"login.oidc-only", http.StatusServiceUnavailable},
	LoginOIDCNoAnswer:   {"login.oidc-no-answer", http.StatusServiceUnavailable},
	LoginOIDCNoRole:     {"login.oidc-no-role", http.StatusForbidden},
	LoginOIDCExpired:    {"login.oidc-expired", http.StatusUnauthorized},
	LoginOIDCRefused:    {"login.oidc-refused", http.StatusUnauthorized},
}

// Login is the content of the login page (docs/screens/login.md).
type Login struct {
	PlainHTTP *PlainHTTP
	// SetupNotDone replaces the form while no user exists.
	SetupNotDone bool
	// LocalForm shows the user name and the password; BreakGlassForm shows the secret of the break-glass admin in
	// their place, and BreakGlassLink the link to it.
	LocalForm, BreakGlassForm, BreakGlassLink bool
	// Ended says why the last session ended; Error why the last login failed.
	Ended, Error *Message
	// Wait is the time the button stays off after a failure that makes the account wait.
	Wait *Message
	// UserWebURL links to the user web UI after a refused admin login.
	UserWebURL string
	// Name is the user name of the failed login, so that only the password is typed again.
	Name string
	// Next is the local path that the browser goes back to after the login; empty for the start page.
	Next string
	// OIDC shows the button of the OIDC login; OIDCFailed labels the error line as a failed OIDC login.
	OIDC, OIDCFailed bool
}

// formBreakGlass is the query of the login page that shows the form of the break-glass admin.
const formBreakGlass = "break-glass"

// LoginPage is the handler of GET /login.
func (s *Site) LoginPage() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		s.renderLogin(w, r, http.StatusOK, func(v *Login) {
			if v.BreakGlassLink && q.Get("form") == formBreakGlass {
				v.BreakGlassForm, v.BreakGlassLink, v.LocalForm = true, false, false
			}
			v.Ended = s.ended(q.Get("ended"))
			v.Next = s.next(q.Get("next"))
		})
	})
}

// LoginSubmit is the handler of POST /login. It runs the login of the core. A success goes to the page the login
// came from, a local path. A failure shows the login page again with its line and status, so that a failed login
// never looks like a success. A code it does not know answers 500 with a fixed text.
func (s *Site) LoginSubmit() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.answer(w, r, s.o.Submit(w, r)) })
}

// oidcStep is the handler of a step of the OIDC login: the start sends the browser to the provider, and the
// callback ends like a login with a password, with a page that moves on instead of a redirect.
func (s *Site) oidcStep(step func(w http.ResponseWriter, r *http.Request) LoginResult) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := step(w, r)
		switch res.Code {
		case LoginRedirect:
			// The address comes from the discovery document of the provider: only https leaves this page.
			if u, err := url.Parse(res.Location); err != nil || u.Scheme != "https" || u.Host == "" {
				s.o.Logger.Error("the OIDC login cannot start: the provider gave no https address", "admin", s.o.Admin)
				Plain(w, http.StatusInternalServerError, "mirror cannot start the OIDC login")
				return
			}
			s.forward(w, r, Forward{Provider: true, Href: res.Location})
		case LoginOK:
			next, ok := s.o.LocalPath(res.Next)
			if !ok {
				next = "/"
			}
			s.forward(w, r, Forward{Href: next})
		case LoginOIDCOff:
			Plain(w, http.StatusNotFound, "not found")
		default:
			s.answer(w, r, res)
		}
	})
}

// Forward is the content of a page that sends the browser on at once, without a script: to the provider at the
// start of an OIDC login, or back to a page of mirror at its end.
type Forward struct {
	Provider bool
	Href     string
}

// forward answers with a page that sends the browser on to f.Href. Neither step of the OIDC login can answer with a
// redirect. The start is a form, and a browser may apply CSP form-action 'self' (CSP Level 3, section 6.4.1) to the
// redirect that follows a form submission, and then refuse the redirect to the provider. The way back from the
// provider is a navigation that the page of another site started, and a redirect stays part of it, so the
// SameSite=Strict session cookie would be missing on the next page (draft-ietf-httpbis-rfc6265bis, section
// 5.6.7.1). The refresh of this page is a navigation that a page of mirror starts. html/template escapes Href as a
// URL in the refresh, so only an http, https, or relative address gets in.
func (s *Site) forward(w http.ResponseWriter, r *http.Request, f Forward) {
	w.Header().Set("Cache-Control", "no-store")
	lang, fromHeader := s.o.Lang(r)
	s.r.Render(w, Page{Name: "continue", Lang: lang, FromHeader: fromHeader, Admin: s.o.Admin, Data: f,
		Refresh: f.Href})
}

// answer writes the end of a login: a success goes to the page the login came from, a local path. A failure shows
// the login page again with its line and status, so that a failed login never looks like a success. A code it does
// not know answers 500 with a fixed text.
func (s *Site) answer(w http.ResponseWriter, r *http.Request, res LoginResult) {
	switch res.Code {
	case LoginOK:
		next, ok := s.o.LocalPath(res.Next)
		if !ok {
			next = "/"
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	case LoginToken:
		Plain(w, http.StatusUnauthorized, "the web UI takes no API token; send it to the API under /api/v1")
		return
	}
	f, ok := loginFailures[res.Code]
	if !ok {
		s.o.Logger.Error("a login ended with a code the web UI does not know", "admin", s.o.Admin)
		Plain(w, http.StatusInternalServerError, "mirror cannot show this page")
		return
	}
	s.renderLogin(w, r, f.status, func(v *Login) { s.failed(v, r, f, res) })
}

// failed puts the line of failure f of result res into the login page v of the request r.
func (s *Site) failed(v *Login, r *http.Request, f loginFailure, res LoginResult) {
	v.Error = &Message{Key: f.key}
	v.OIDCFailed = strings.HasPrefix(res.Code, "oidc-")
	if res.Code == LoginWait {
		secs := whole(res.Wait, time.Second)
		v.Error.Args = []string{"count", strconv.Itoa(res.Failures), "seconds", secs}
		v.Wait = &Message{Key: "login.disabled-for", Args: []string{"seconds", secs}}
	}
	// The core has read the form; a login with the secret failed in the break-glass form.
	breakGlass := r.PostForm.Get("secret") != ""
	if breakGlass && v.BreakGlassLink {
		v.BreakGlassForm, v.BreakGlassLink, v.LocalForm = true, false, false
	}
	if res.Code == LoginNoAdminRole {
		// The account cannot use this port: the page shows the way to the user web UI, not the form again.
		v.LocalForm, v.BreakGlassForm, v.BreakGlassLink, v.OIDC = false, false, false, false
		v.UserWebURL = s.o.UserWebURL
	}
	if !breakGlass {
		v.Name = r.PostForm.Get("name")
	}
	v.Next = s.next(r.PostForm.Get("next"))
}

// next returns p when it is a local path other than the start page, else "".
func (s *Site) next(p string) string {
	if p, ok := s.o.LocalPath(p); ok && p != "/" {
		return p
	}
	return ""
}

// setupGate sends every path of the admin port but the static files to the setup page while no user exists
// (docs/screens/login.md, "Setup mode"). The user port shows "Setup not done" on its login page only.
func (s *Site) setupGate(next http.Handler) http.Handler {
	if !s.o.Admin {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, StaticPrefix) {
			next.ServeHTTP(w, r)
			return
		}
		if done, err := s.o.SetupDone(r.Context()); err == nil && done {
			next.ServeHTTP(w, r)
			return
		}
		// TODO(#31): the setup wizard of docs/screens/setup-wizard.md. Until it exists, every path of the admin
		// port shows "Setup not done", or "unavailable" when the users cannot be read.
		s.renderLogin(w, r, http.StatusServiceUnavailable, nil)
	})
}

// renderLogin renders the login page for the state of the port, changed by edit.
func (s *Site) renderLogin(w http.ResponseWriter, r *http.Request, status int, edit func(*Login)) {
	lang, fromHeader := s.o.Lang(r)
	page := Page{Name: "login", Status: status, Lang: lang, FromHeader: fromHeader, Admin: s.o.Admin}
	st, err := s.o.State(r.Context())
	if err != nil {
		s.o.Logger.Error("the login page cannot read the login state", "admin", s.o.Admin)
		page.Status, page.Data = http.StatusServiceUnavailable, Login{PlainHTTP: s.o.PlainHTTP,
			Error: &Message{Key: "login.unavailable"}}
		s.r.Render(w, page)
		return
	}
	v := Login{PlainHTTP: s.o.PlainHTTP, SetupNotDone: !st.SetupDone, LocalForm: st.LocalAccounts,
		BreakGlassLink: s.o.Admin && st.BreakGlass, OIDC: st.OIDC && s.o.OIDCStart != nil}
	if st.SetupDone && edit != nil {
		edit(&v)
	}
	page.Data = v
	s.r.Render(w, page)
}

// ended is the line of a session that mirror ended, from the reason the session check put into the query. The
// query comes from the browser, so only a known reason shows, and it shows the settings of this port.
func (s *Site) ended(reason string) *Message {
	switch reason {
	case "idle":
		return &Message{Key: "login.session-idle", Args: []string{"minutes", whole(s.o.IdleTimeout, time.Minute)}}
	case "max-age":
		return &Message{Key: "login.session-age", Args: []string{"hours", whole(s.o.MaxSessionAge, time.Hour)}}
	}
	return nil
}

// whole is d in whole units, rounded down.
func whole(d, unit time.Duration) string {
	return strconv.FormatInt(int64(d/unit), 10)
}
