// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// TokenState is the state of a token in a list: active, rotated, expired, or revoked.
type TokenState string

// The states of a token. A revocation wins over every other state, and a rotation over the expiry
// (api/openapi.yaml, TokenState).
const (
	TokenActive  TokenState = "active"
	TokenRotated TokenState = "rotated"
	TokenExpired TokenState = "expired"
	TokenRevoked TokenState = "revoked"
)

// StateOf returns the state of t at now.
func StateOf(t store.Token, now time.Time) TokenState {
	switch {
	case !t.RevokedAt.IsZero():
		return TokenRevoked
	case t.ReplacedBy != "":
		return TokenRotated
	case !now.Before(t.ExpiresAt):
		return TokenExpired
	}
	return TokenActive
}

// ListedToken is a token as a list shows it: never its value or the hash of its secret.
type ListedToken struct {
	ID   string
	Name string
	Kind TokenKind
	// OwnerID is the user of a personal token; 0 for a machine token.
	OwnerID int64
	// CreatedBy is the actor that created the token, user:<id> or local:<name>.
	CreatedBy   string
	Scopes      []string
	Mirrors     []string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	RevokedAt   time.Time
	RotatedFrom string
	ReplacedBy  string
	GraceUntil  time.Time
	State       TokenState
}

// ListTokens returns every token, expired, revoked, and rotated ones included, ordered by creation time. It needs
// tokens.write, which a logged-in admin and an operator on the host have and no token has: the list names the tokens
// of every user (docs/concepts/05-roles-and-auth.md).
func (m *Manager) ListTokens(ctx context.Context, by Actor) ([]ListedToken, error) {
	if err := Allow(by, TokensWrite, ""); err != nil {
		return nil, err
	}
	all, err := m.st.Tokens(ctx)
	if err != nil {
		return nil, unavailable(err)
	}
	now := m.now()
	out := make([]ListedToken, len(all))
	for i, t := range all {
		out[i] = ListedToken{ID: t.ID, Name: t.Name, Kind: TokenKind(t.Kind), OwnerID: t.OwnerID,
			CreatedBy: t.CreatedBy, Scopes: t.Scopes, Mirrors: t.Mirrors, CreatedAt: t.CreatedAt,
			ExpiresAt: t.ExpiresAt, RevokedAt: t.RevokedAt, RotatedFrom: t.RotatedFrom, ReplacedBy: t.ReplacedBy,
			GraceUntil: t.GraceUntil, State: StateOf(t, now)}
	}
	return out, nil
}
