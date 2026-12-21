// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"net/http"
	"strconv"
	"time"
)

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
		})
	})
}

// LoginSubmit is the handler of POST /login. It runs the login of the core. A success, and an answer it does not
// know, go to the browser as the core wrote them. A known failure shows the login page again with its line, under
// the status code of the core, so that a failed login never looks like a success.
func (s *Site) LoginSubmit() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := newRecorder()
		s.o.Submit.ServeHTTP(rec, r)
		f, ok := loginFailure(rec.status, rec.body.String())
		if rec.status == http.StatusSeeOther || !ok {
			rec.copyTo(w)
			return
		}
		if v := rec.header.Get("Retry-After"); v != "" {
			w.Header().Set("Retry-After", v)
		}
		// The core has read the form; a login with the secret failed in the break-glass form.
		breakGlass := r.PostForm.Get("secret") != ""
		s.renderLogin(w, r, rec.status, func(v *Login) {
			v.Error, v.Wait = &f.msg, f.wait
			if breakGlass && v.BreakGlassLink {
				v.BreakGlassForm, v.BreakGlassLink, v.LocalForm = true, false, false
			}
			if f.noAdmin {
				// The account cannot use this port: the page shows the way to the user web UI, not the form again.
				v.LocalForm, v.BreakGlassForm, v.BreakGlassLink = false, false, false
				v.UserWebURL = s.o.UserWebURL
			}
			if !breakGlass {
				v.Name = r.PostForm.Get("name")
			}
		})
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
		BreakGlassLink: s.o.Admin && st.BreakGlass}
	if st.SetupDone {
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
