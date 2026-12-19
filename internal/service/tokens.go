// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/tobias-nawa/mirror/internal/auth"
)

// Tokens is the Authenticator of the repository port on the accounts and tokens of internal/auth.
type Tokens struct {
	m *auth.Manager
}

var _ Authenticator = (*Tokens)(nil)

// NewTokens returns the token check of m.
func NewTokens(m *auth.Manager) *Tokens { return &Tokens{m: m} }

// Authenticate checks a token. Only a pull token works on the repository port: an API token that is valid
// elsewhere is not a credential here (docs/concepts/05-roles-and-auth.md), so it gets ErrUnauthenticated like an
// unknown one. A database that cannot be read is an error that is neither, and the request is refused.
func (t *Tokens) Authenticate(ctx context.Context, token string) (Caller, error) {
	a, err := t.m.Authenticate(ctx, token)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return Caller{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	case err != nil:
		return Caller{}, err
	case !auth.TokenUsableOn(a, auth.RepositoryPort):
		return Caller{}, fmt.Errorf("%w: only a pull token works on the repository port", ErrUnauthenticated)
	}
	c, _ := a.Token()
	return Caller{TokenID: c.ID, actor: a}, nil
}

// MayPull checks the scope pull of the token on the mirror. A Caller that Authenticate did not make may pull
// nothing.
func (t *Tokens) MayPull(_ context.Context, who Caller, mirror string) error {
	if _, ok := who.actor.Token(); !ok {
		return fmt.Errorf("%w: the caller was not checked by this token check", ErrForbidden)
	}
	err := auth.Allow(who.actor, auth.Pull, mirror)
	if errors.Is(err, auth.ErrForbidden) {
		return fmt.Errorf("%w: %w", ErrForbidden, err)
	}
	return err
}
