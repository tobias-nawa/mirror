// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userweb

import (
	"context"
	"net/http"

	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// Account is what the pages of the user port change and read for the person of a session. *user.Web implements it.
type Account interface {
	Caller(ctx context.Context) (user.Caller, bool)
	MirrorNames() []string
	TokenForm(who user.Caller, machine bool) user.TokenForm
	OwnTokens(ctx context.Context, who user.Caller) ([]user.TokenView, error)
	CreateToken(ctx context.Context, who user.Caller, req user.TokenRequest) (user.IssuedToken, error)
	RotateToken(ctx context.Context, who user.Caller, id string) (user.IssuedToken, error)
	RevokeToken(ctx context.Context, who user.Caller, id string) error
	MirrorForm() user.MirrorForm
}

// errNoCaller answers a page whose request has no person: the session check runs first, so it does not happen.
var errNoCaller = user.NewProblem(user.ProblemUnauthenticated, "the session ended; log in again")

// caller returns the person of the session of r as the caller of the operations.
func caller(a Account, r *http.Request) (user.Caller, error) {
	who, ok := a.Caller(r.Context())
	if !ok {
		return who, errNoCaller
	}
	return who, nil
}

// tokenCore is the core of the token pages of the user port: the own tokens only.
func tokenCore(a Account) web.TokenCore {
	return web.TokenCore{
		Lists: func(r *http.Request) (web.TokenLists, error) {
			who, err := caller(a, r)
			if err != nil {
				return web.TokenLists{}, err
			}
			own, err := a.OwnTokens(r.Context(), who)
			return web.TokenLists{Own: tokenRows(own, true), CreatePerson: true}, err
		},
		Form: func(r *http.Request, _ bool) web.TokenForm {
			who, _ := a.Caller(r.Context())
			return tokenForm(a.TokenForm(who, false))
		},
		Create: func(r *http.Request, in web.TokenInput) (web.IssuedToken, error) {
			who, err := caller(a, r)
			if err != nil {
				return web.IssuedToken{}, err
			}
			t, err := a.CreateToken(r.Context(), who, tokenRequest(in, false))
			return issued(t), err
		},
		Rotate: func(r *http.Request, id string) (web.IssuedToken, error) {
			who, err := caller(a, r)
			if err != nil {
				return web.IssuedToken{}, err
			}
			t, err := a.RotateToken(r.Context(), who, id)
			return issued(t), err
		},
		Revoke: func(r *http.Request, id string) error {
			who, err := caller(a, r)
			if err != nil {
				return err
			}
			return a.RevokeToken(r.Context(), who, id)
		},
		Refusal: user.Refusal,
	}
}

// tokenRows turns tokens into the rows of a list; own marks the tokens of the person, who may rotate them.
func tokenRows(tokens []user.TokenView, own bool) []web.TokenRow {
	out := make([]web.TokenRow, 0, len(tokens))
	for _, t := range tokens {
		row := web.TokenRow{ID: t.ID, Name: t.Name, Kind: t.Kind, Created: t.CreatedAt, Expires: t.ExpiresAt,
			State: t.State, Scope: t.Mirrors, Revoke: t.State == user.TokenActive || t.State == user.TokenRotated}
		row.Rotate = own && t.State == user.TokenActive
		if t.Kind == "api" {
			row.Scope = t.Scopes
		}
		if t.Owner != nil {
			row.Owner = t.Owner.Name
		}
		if t.State == user.TokenRotated {
			row.GraceUntil = t.GraceUntil
		}
		out = append(out, row)
	}
	return out
}

func tokenForm(f user.TokenForm) web.TokenForm {
	return web.TokenForm{Pull: f.Pull, Scopes: f.Scopes, Mirrors: f.Mirrors, Lifetime: f.Lifetime, Max: f.Max}
}

func tokenRequest(in web.TokenInput, machine bool) user.TokenRequest {
	return user.TokenRequest{Kind: in.Kind, Name: in.Name, Machine: machine, Scopes: in.Scopes, Mirrors: in.Mirrors,
		Lifetime: in.Lifetime}
}

func issued(t user.IssuedToken) web.IssuedToken {
	scope := t.Mirrors
	if t.Kind == "api" {
		scope = t.Scopes
	}
	return web.IssuedToken{Value: t.Secret.Reveal(), ID: t.ID, Name: t.Name, Kind: string(t.Kind), Scope: scope,
		Expires: t.ExpiresAt, OldWorksUntil: t.OldWorksUntil}
}
