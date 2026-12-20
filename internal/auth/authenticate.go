// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// noSecret is compared when the token has no known id, so every request compares one hash.
var noSecret [32]byte

// Authenticate checks a token as the client sent it and returns its actor. The lookup is by the id in the token,
// and the hash of the secret is compared in constant time with the one stored for that id. An unknown or
// malformed token and a wrong secret get ErrUnauthenticated; an expired or revoked token with the right secret
// gets an *EndedError that names it. A personal token of a disabled owner, or of an owner whose role this
// version does not know, and a token with a scope this version does not know, are refused whole. A store that
// cannot be read gives ErrUnavailable.
func (m *Manager) Authenticate(ctx context.Context, raw string) (Actor, error) {
	pt, parsed := parseToken(raw)
	sum := sha256.Sum256([]byte(pt.secret))
	if !parsed {
		equal(sum[:], noSecret[:])
		return Actor{}, ErrUnauthenticated
	}
	t, err := m.st.Token(ctx, pt.id)
	if errors.Is(err, store.ErrNotFound) {
		equal(sum[:], noSecret[:])
		return Actor{}, ErrUnauthenticated
	}
	if err != nil {
		return Actor{}, unavailable(err)
	}
	if !equal(sum[:], t.SecretSHA256[:]) || t.Kind != string(pt.kind) {
		return Actor{}, ErrUnauthenticated
	}
	now := m.now()
	if err := ended(t, now); err != nil {
		return Actor{}, err
	}
	c := Credential{ID: t.ID, Name: t.Name, Kind: TokenKind(t.Kind), Mirrors: t.Mirrors}
	if c.Scopes, err = parseScopes(t.Name, t.Scopes); err != nil {
		return Actor{}, err
	}
	if t.OwnerID != 0 {
		owner, err := m.owner(ctx, t)
		if err != nil {
			return Actor{}, err
		}
		c.Owner = &owner
	}
	return tokenActor(c), nil
}

// ended returns an *EndedError when t is revoked, past the overlap of its rotation, or expired at now. A revocation
// is in effect at once, also when its time lies after now: the clock of this node can step back after the revocation.
func ended(t store.Token, now time.Time) error {
	switch {
	case !t.RevokedAt.IsZero():
		return &EndedError{Name: t.Name, At: t.RevokedAt, End: Revoked}
	case !t.GraceUntil.IsZero() && !now.Before(t.GraceUntil) && now.Before(t.ExpiresAt):
		return &EndedError{Name: t.Name, At: t.GraceUntil, End: Rotated}
	case !now.Before(t.ExpiresAt):
		return &EndedError{Name: t.Name, At: t.ExpiresAt, End: Expired}
	}
	return nil
}

// owner returns the owner of the personal token t as the owner is now.
func (m *Manager) owner(ctx context.Context, t store.Token) (Person, error) {
	u, err := m.st.User(ctx, t.OwnerID)
	if errors.Is(err, store.ErrNotFound) {
		return Person{}, ErrUnauthenticated
	}
	if err != nil {
		return Person{}, unavailable(err)
	}
	if u.Disabled {
		return Person{}, fmt.Errorf("%w: the owner of token %s is disabled", ErrUnauthenticated, t.Name)
	}
	role, err := ParseRole(u.Role)
	if err != nil {
		return Person{}, fmt.Errorf("%w: the owner of token %s has the role %q, which this version does not know",
			ErrUnauthenticated, t.Name, u.Role)
	}
	return Person{ID: u.ID, Name: u.Name, Role: role, BreakGlass: u.Kind == store.UserBreakGlass}, nil
}

// parseScopes reads the stored scopes of token name. One scope this version does not know, or one that no token may
// hold, such as alerts.write in a row an older build wrote, refuses the whole token, never a token cut down to the
// other scopes.
func parseScopes(name string, stored []string) ([]Scope, error) {
	out := make([]Scope, 0, len(stored))
	for _, v := range stored {
		s, err := ParseScope(v)
		if err != nil {
			return nil, fmt.Errorf("%w: token %s: %v; the whole token is refused", ErrUnauthenticated, name, err)
		}
		if personOnly(s) {
			return nil, fmt.Errorf("%w: token %s holds %s, which no token may hold; the whole token is refused",
				ErrUnauthenticated, name, s)
		}
		out = append(out, s)
	}
	return out, nil
}
