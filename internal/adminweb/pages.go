// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"context"
	"net/http"
	"net/url"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// Account is what the pages of the admin port change for the person of a session: the changes that only a person
// makes, never a token (docs/concepts/05-roles-and-auth.md). *user.Web implements it.
type Account interface {
	Caller(ctx context.Context) (user.Caller, bool)
	MirrorNames() []string
	TokenForm(who user.Caller, machine bool) user.TokenForm
	OwnTokens(ctx context.Context, who user.Caller) ([]user.TokenView, error)
	CreateToken(ctx context.Context, who user.Caller, req user.TokenRequest) (user.IssuedToken, error)
	RotateToken(ctx context.Context, who user.Caller, id string) (user.IssuedToken, error)
	RevokeToken(ctx context.Context, who user.Caller, id string) error
	AddUser(ctx context.Context, who user.Caller, u user.NewUser) (int64, error)
	SetUserRole(ctx context.Context, who user.Caller, id int64, role string) error
	SetUserDisabled(ctx context.Context, who user.Caller, id int64, disabled bool) error
	SetOneTimePassword(ctx context.Context, who user.Caller, id int64, password string) error
	EndUserSessions(ctx context.Context, who user.Caller, id int64) (int64, error)
	NewBreakGlass(ctx context.Context, who user.Caller, rotate bool) (user.BreakGlassSecret, error)
	AcknowledgeAlerts(ctx context.Context, who user.Caller, ids []string, note string) ([]user.AckOutcome, error)
}

// pages are the pages of the admin port after the login. Each calls one operation of the core per change, with the
// person of the session as the caller; the core checks the role again.
type pages struct {
	site    *web.Site
	acc     Account
	ops     *admin.Ops
	version string
}

// errNoCaller answers a page whose request has no person: the session check runs first, so it does not happen.
var errNoCaller = admin.NewProblem(admin.ProblemUnauthenticated, "the session ended; log in again")

// caller returns the person of the session of r as the caller of the operations.
func (p pages) caller(r *http.Request) (user.Caller, error) {
	who, ok := p.acc.Caller(r.Context())
	if !ok {
		return who, errNoCaller
	}
	return who, nil
}

// handle registers a page after the login.
func (p pages) handle(mux *http.ServeMux, pattern string, h http.HandlerFunc) {
	mux.Handle(pattern, p.site.Require(h))
}

// refused writes the notice of a refused call: key names the action, the reason comes from the core, and back is
// the page to go back to.
func (p pages) refused(w http.ResponseWriter, r *http.Request, key, back string, err error) {
	status, detail := user.Refusal(err)
	p.site.Notice(w, r, status, web.Message{Key: key, Args: []string{"reason", detail}}, back)
}

// readForm reads the form of a POST and answers 400 when it cannot.
func readForm(w http.ResponseWriter, r *http.Request) bool {
	if !web.ReadForm(w, r) {
		web.Plain(w, http.StatusBadRequest, "the form cannot be read")
		return false
	}
	return true
}

// etag returns the ETag that a form carries for If-Match, or none.
func etag(f url.Values) []string {
	if v := f.Get("etag"); v != "" {
		return []string{v}
	}
	return nil
}

// query parses the query of a list from fixed pairs of name and value; an empty value is left out.
func query(known []string, pairs ...string) (admin.Query, error) {
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			v.Set(pairs[i], pairs[i+1])
		}
	}
	return admin.ParseQuery(v.Encode(), known...)
}

// register registers every page of the admin port after the login.
func (p pages) register(mux *http.ServeMux) {
	p.handle(mux, "GET /{$}", p.dashboard)
	p.site.Tokens(mux, p.tokenCore())
	p.users(mux)
	p.alerts(mux)
	p.exemptions(mux)
	p.audit(mux)
	p.entries(mux)
}
