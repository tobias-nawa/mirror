// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"net/http"
	"strconv"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// The pages of docs/screens/users-roles.md. Every read needs users.read and every change users.write or auth.write,
// which only an admin has; the core refuses anyone else.

// usersPath is the path of the list of users.
const usersPath = "/users"

// roles are the roles a form offers, from the lowest.
var roles = []string{"reader", "developer", "security-admin", "admin"}

// userList is the content of the list of users.
type userList struct {
	Users []admin.UserView
	// Me is the name of the person of the session: the own row has no Edit.
	Me string
	// BreakGlass is the break-glass admin; ID is 0 when none exists.
	BreakGlass admin.UserView
}

// userEdit is the content of the page of one user.
type userEdit struct {
	User    admin.UserView
	Roles   []string
	Own     bool
	Refused []web.Message
}

// userAdd is the content of the form of a new local account.
type userAdd struct {
	Name, Role string
	Roles      []string
	Refused    []web.Message
}

// userPassword is the content of the form of a one-time password.
type userPassword struct {
	User    admin.UserView
	Refused []web.Message
}

// breakGlass is the content of the confirmation and of the page that shows the secret once.
type breakGlass struct {
	Exists bool
	Secret string
	At     time.Time
	By     string
}

func (p pages) users(mux *http.ServeMux) {
	p.handle(mux, "GET "+usersPath, p.userList)
	p.handle(mux, "GET "+usersPath+"/new", p.userAddForm)
	p.handle(mux, "POST "+usersPath, p.userAdd)
	p.handle(mux, "GET "+usersPath+"/break-glass", p.breakGlassConfirm)
	p.handle(mux, "POST "+usersPath+"/break-glass", p.breakGlassNew)
	p.handle(mux, "GET "+usersPath+"/{id}", p.userEdit)
	p.handle(mux, "POST "+usersPath+"/{id}/role", p.userRole)
	p.handle(mux, "POST "+usersPath+"/{id}/disable", p.userState(true))
	p.handle(mux, "POST "+usersPath+"/{id}/enable", p.userState(false))
	p.handle(mux, "POST "+usersPath+"/{id}/sessions", p.userSessions)
	p.handle(mux, "GET "+usersPath+"/{id}/password", p.userPasswordForm)
	p.handle(mux, "POST "+usersPath+"/{id}/password", p.userPassword)
}

// readUsers returns every user, the break-glass admin apart.
func (p pages) readUsers(r *http.Request) (userList, error) {
	who, err := p.caller(r)
	if err != nil {
		return userList{}, err
	}
	page, err := p.ops.ListUsers(r.Context(), who, mustQuery(admin.UserListParams, "limit", "500"))
	if err != nil {
		return userList{}, err
	}
	out := userList{Users: page.Items}
	if v, ok := p.view(r.Context()); ok {
		out.Me = v.Name
	}
	for _, u := range page.Items {
		if u.Kind == "break-glass" {
			out.BreakGlass = u
		}
	}
	return out, nil
}

func (p pages) userList(w http.ResponseWriter, r *http.Request) {
	list, err := p.readUsers(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", "/", err)
		return
	}
	p.site.Render(w, r, "users", 0, list)
}

func (p pages) userAddForm(w http.ResponseWriter, r *http.Request) {
	if _, err := p.readUsers(r); err != nil {
		p.refused(w, r, "common.cannot-read", "/", err)
		return
	}
	p.site.Render(w, r, "users-add", 0, userAdd{Role: "developer", Roles: roles})
}

func (p pages) userAdd(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	f := r.PostForm
	in := userAdd{Name: f.Get("name"), Role: f.Get("role"), Roles: roles}
	if f.Get("password") != f.Get("repeat") {
		in.Refused = []web.Message{{Key: "users-roles.password-repeat"}}
		p.site.Render(w, r, "users-add", http.StatusBadRequest, in)
		return
	}
	who, err := p.caller(r)
	if err == nil {
		_, err = p.acc.AddUser(r.Context(), who, user.NewUser{Name: in.Name, Role: in.Role,
			Password: f.Get("password")})
	}
	if err != nil {
		status, detail := user.Refusal(err)
		in.Refused = []web.Message{{Key: "users-roles.not-added", Args: []string{"reason", detail}}}
		p.site.Render(w, r, "users-add", status, in)
		return
	}
	web.SeeOther(w, usersPath)
}

// readUser returns the user of the path and whether it is the person of the session.
func (p pages) readUser(r *http.Request) (userEdit, error) {
	who, err := p.caller(r)
	if err != nil {
		return userEdit{}, err
	}
	u, err := p.ops.GetUser(r.Context(), who, r.PathValue("id"))
	if err != nil {
		return userEdit{}, err
	}
	v, _ := p.view(r.Context())
	return userEdit{User: u, Roles: roles, Own: v.Name == u.Name}, nil
}

func (p pages) userEdit(w http.ResponseWriter, r *http.Request) {
	e, err := p.readUser(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", usersPath, err)
		return
	}
	p.site.Render(w, r, "users-edit", 0, e)
}

// userChange runs one change of the user of the path. It goes back to the page of the user, or shows that page
// with the reason the core refused the change.
func (p pages) userChange(w http.ResponseWriter, r *http.Request, change func(who user.Caller, id int64) error) {
	if !readForm(w, r) {
		return
	}
	e, err := p.readUser(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", usersPath, err)
		return
	}
	who, err := p.caller(r)
	if err == nil {
		err = change(who, e.User.ID)
	}
	if err != nil {
		status, detail := user.Refusal(err)
		e.Refused = []web.Message{{Key: "users-roles.not-saved", Args: []string{"reason", detail}}}
		p.site.Render(w, r, "users-edit", status, e)
		return
	}
	web.SeeOther(w, usersPath+"/"+strconv.FormatInt(e.User.ID, 10))
}

func (p pages) userRole(w http.ResponseWriter, r *http.Request) {
	p.userChange(w, r, func(who user.Caller, id int64) error {
		return p.acc.SetUserRole(r.Context(), who, id, r.PostForm.Get("role"))
	})
}

func (p pages) userState(disabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.userChange(w, r, func(who user.Caller, id int64) error {
			return p.acc.SetUserDisabled(r.Context(), who, id, disabled)
		})
	}
}

func (p pages) userSessions(w http.ResponseWriter, r *http.Request) {
	p.userChange(w, r, func(who user.Caller, id int64) error {
		_, err := p.acc.EndUserSessions(r.Context(), who, id)
		return err
	})
}

func (p pages) userPasswordForm(w http.ResponseWriter, r *http.Request) {
	e, err := p.readUser(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", usersPath, err)
		return
	}
	p.site.Render(w, r, "users-password", 0, userPassword{User: e.User})
}

func (p pages) userPassword(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	e, err := p.readUser(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", usersPath, err)
		return
	}
	f := r.PostForm
	if f.Get("password") != f.Get("repeat") {
		p.site.Render(w, r, "users-password", http.StatusBadRequest, userPassword{User: e.User,
			Refused: []web.Message{{Key: "users-roles.password-repeat"}}})
		return
	}
	who, err := p.caller(r)
	if err == nil {
		err = p.acc.SetOneTimePassword(r.Context(), who, e.User.ID, f.Get("password"))
	}
	if err != nil {
		status, detail := user.Refusal(err)
		p.site.Render(w, r, "users-password", status, userPassword{User: e.User,
			Refused: []web.Message{{Key: "users-roles.not-saved", Args: []string{"reason", detail}}}})
		return
	}
	web.SeeOther(w, usersPath+"/"+strconv.FormatInt(e.User.ID, 10))
}

func (p pages) breakGlassConfirm(w http.ResponseWriter, r *http.Request) {
	list, err := p.readUsers(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", usersPath, err)
		return
	}
	p.site.Render(w, r, "users-break-glass", 0, breakGlass{Exists: list.BreakGlass.ID != 0})
}

// breakGlassNew creates the break-glass admin or rotates its secret, and shows the secret in the answer to the POST:
// once, never after a redirect, so that no later page can show it again.
func (p pages) breakGlassNew(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	list, err := p.readUsers(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", usersPath, err)
		return
	}
	who, err := p.caller(r)
	var secret user.BreakGlassSecret
	if err == nil {
		secret, err = p.acc.NewBreakGlass(r.Context(), who, list.BreakGlass.ID != 0)
	}
	if err != nil {
		p.refused(w, r, "users-roles.not-saved", usersPath, err)
		return
	}
	p.site.Render(w, r, "users-break-glass", 0, breakGlass{Exists: true, Secret: secret.Reveal(),
		At: time.Now().UTC(), By: list.Me})
}
