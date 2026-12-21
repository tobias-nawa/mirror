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

// expiryWarning is how long before its expiry a machine token shows the warning of the alert token-expiring
// (docs/screens/tokens.md, "Elements").
const expiryWarning = 14 * 24 * time.Hour

// tokenStates are the states of the filter of the tokens of users.
var tokenStates = []string{user.TokenActive, user.TokenRotated, user.TokenExpired, user.TokenRevoked}

// tokenCore is the core of the token pages of the admin port: the own tokens, and for a person who may read every
// token, the machine tokens and the tokens of users.
func (p pages) tokenCore() web.TokenCore {
	return web.TokenCore{
		Lists: p.tokenLists,
		Form: func(r *http.Request, machine bool) web.TokenForm {
			who, _ := p.acc.Caller(r.Context())
			f := p.acc.TokenForm(who, machine)
			return web.TokenForm{Pull: f.Pull, Scopes: f.Scopes, Mirrors: f.Mirrors, Lifetime: f.Lifetime, Max: f.Max}
		},
		Create: func(r *http.Request, in web.TokenInput) (web.IssuedToken, error) {
			who, err := p.caller(r)
			if err != nil {
				return web.IssuedToken{}, err
			}
			t, err := p.acc.CreateToken(r.Context(), who, user.TokenRequest{Kind: in.Kind, Name: in.Name,
				Machine: in.Machine, Scopes: in.Scopes, Mirrors: in.Mirrors, Lifetime: in.Lifetime})
			return issued(t), err
		},
		Rotate: func(r *http.Request, id string) (web.IssuedToken, error) {
			who, err := p.caller(r)
			if err != nil {
				return web.IssuedToken{}, err
			}
			t, err := p.acc.RotateToken(r.Context(), who, id)
			return issued(t), err
		},
		Revoke: func(r *http.Request, id string) error {
			who, err := p.caller(r)
			if err != nil {
				return err
			}
			return p.acc.RevokeToken(r.Context(), who, id)
		},
		Refusal: user.Refusal,
	}
}

// tokenLists reads the sections of the token page. The machine tokens and the tokens of users need tokens.read; a
// security admin, who lacks it, sees the own tokens only.
func (p pages) tokenLists(r *http.Request) (web.TokenLists, error) {
	who, err := p.caller(r)
	if err != nil {
		return web.TokenLists{}, err
	}
	own, err := p.acc.OwnTokens(r.Context(), who)
	if err != nil {
		return web.TokenLists{}, err
	}
	out := web.TokenLists{Own: tokenRows(own, false, time.Time{}), CreatePerson: true}
	q, _ := query(admin.TokenListParams, "machine", "true", "limit", "500")
	machine, err := p.ops.ListTokens(r.Context(), who, q)
	switch {
	case err != nil && admin.AsProblem(err).Code == admin.ProblemForbidden:
		return out, nil
	case err != nil:
		return out, err
	}
	now := time.Now()
	out.Machine, out.ShowMachine, out.CreateMachine = tokenRows(machine.Items, true, now), true, true
	out.ShowUsers, out.FilterStates = true, tokenStates
	out.UserFilter, out.StateFilter = r.URL.Query().Get("user"), r.URL.Query().Get("state")
	users, err := p.ops.ListUsers(r.Context(), who, mustQuery(admin.UserListParams, "limit", "500"))
	if err != nil {
		return out, err
	}
	for _, u := range users.Items {
		out.FilterUsers = append(out.FilterUsers, web.Choice{Value: strconv.FormatInt(u.ID, 10), Label: u.Name})
	}
	pairs := []string{"state", out.StateFilter, "limit", "500", "owner", out.UserFilter}
	if out.UserFilter == "" {
		pairs = append(pairs, "machine", "false")
	}
	if q, err = query(admin.TokenListParams, pairs...); err != nil {
		return out, err
	}
	of, err := p.ops.ListTokens(r.Context(), who, q)
	out.Users = tokenRows(of.Items, false, time.Time{})
	for i := range out.Users {
		out.Users[i].Rotate = false
	}
	return out, err
}

// tokenRows turns tokens into the rows of a list. A personal token of the person and a machine token can be
// rotated; a token of another user cannot, because the rotation would show the new value of that person's
// credential to the admin. With now set, a machine token that expires within expiryWarning shows the warning.
func tokenRows(tokens []user.TokenView, machine bool, now time.Time) []web.TokenRow {
	out := make([]web.TokenRow, 0, len(tokens))
	for _, t := range tokens {
		row := web.TokenRow{ID: t.ID, Name: t.Name, Kind: t.Kind, Created: t.CreatedAt, Expires: t.ExpiresAt,
			State: t.State, Scope: t.Mirrors, Revoke: t.State == user.TokenActive || t.State == user.TokenRotated,
			Rotate: t.State == user.TokenActive}
		if t.Kind == "api" {
			row.Scope = t.Scopes
		}
		if t.Owner != nil {
			row.Owner = t.Owner.Name
		}
		if t.State == user.TokenRotated {
			row.GraceUntil = t.GraceUntil
		}
		if left := t.ExpiresAt.Sub(now); machine && t.State == user.TokenActive && left < expiryWarning {
			row.ExpiresIn = max(left, time.Minute)
		}
		out = append(out, row)
	}
	return out
}

func issued(t user.IssuedToken) web.IssuedToken {
	scope := t.Mirrors
	if t.Kind == "api" {
		scope = t.Scopes
	}
	return web.IssuedToken{Value: t.Secret.Reveal(), ID: t.ID, Name: t.Name, Kind: string(t.Kind), Scope: scope,
		Expires: t.ExpiresAt, OldWorksUntil: t.OldWorksUntil}
}

// mustQuery parses a fixed query of a page.
func mustQuery(known []string, pairs ...string) admin.Query {
	q, err := query(known, pairs...)
	if err != nil {
		panic("adminweb: a fixed query does not parse: " + err.Error())
	}
	return q
}
