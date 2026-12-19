// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// TokenRequest describes a token to create.
type TokenRequest struct {
	Kind TokenKind
	Name string
	// Machine makes a token that belongs to nobody. Otherwise the token belongs to the person who creates it.
	Machine bool
	// Scopes of an API token. A pull token has the scope pull only; Scopes is then empty or exactly pull.
	Scopes []Scope
	// Lifetime is the time until the token expires; 0 takes auth.token_expiry.
	Lifetime time.Duration
	// Port is where the request came from. A personal API token with a scope other than packages.read and
	// exemptions.request is created on the admin port only.
	Port Port
}

// IssuedToken is a new token. Secret is shown once and never again.
type IssuedToken struct {
	ID        string
	Name      string
	Secret    Secret
	ExpiresAt time.Time
}

// CreateToken creates a token for by. A personal token is created by its owner, a person with a session; a
// machine token needs tokens.write, which a logged-in admin and an operator on the host have and no token has.
func (m *Manager) CreateToken(ctx context.Context, by Actor, req TokenRequest) (IssuedToken, error) {
	owner, err := tokenCreator(by, req.Machine)
	if err != nil {
		return IssuedToken{}, err
	}
	if err := checkName("token", req.Name); err != nil {
		return IssuedToken{}, err
	}
	scopes, err := tokenScopes(req, owner)
	if err != nil {
		return IssuedToken{}, err
	}
	life := req.Lifetime
	if life == 0 {
		life = m.set.TokenExpiry
	}
	if life < 0 || life > m.set.TokenMaxExpiry {
		return IssuedToken{}, fmt.Errorf("token %s: a lifetime of %s is not allowed; it must be up to %s "+
			"(auth.token_max_expiry)", req.Name, life, m.set.TokenMaxExpiry)
	}
	t := store.Token{Kind: string(req.Kind), Name: req.Name, OwnerID: owner.ID, Scopes: scopeNames(scopes),
		CreatedBy: by.Name()}
	return m.issue(ctx, t, life, nil)
}

// tokenCreator returns the owner of a new token: the person of the session, or nobody for a machine token.
func tokenCreator(by Actor, machine bool) (Person, error) {
	if machine {
		return Person{}, Allow(by, TokensWrite, "")
	}
	if by.person == nil {
		return Person{}, fmt.Errorf("%w: a personal token is created by its owner after a login", ErrForbidden)
	}
	return *by.person, nil
}

// tokenScopes checks the scopes of req for a token of owner, who is empty for a machine token.
func tokenScopes(req TokenRequest, owner Person) ([]Scope, error) {
	scopes := req.Scopes
	switch req.Kind {
	case PullToken:
		if len(scopes) == 0 {
			scopes = []Scope{Pull}
		}
	case APIToken:
		if len(scopes) == 0 {
			return nil, fmt.Errorf("token %s: an API token needs at least one scope", req.Name)
		}
	default:
		return nil, fmt.Errorf("token %s: unknown kind %q; want pull or api", req.Name, req.Kind)
	}
	for i, s := range scopes {
		if _, err := ParseScope(string(s)); err != nil {
			return nil, fmt.Errorf("token %s: %w", req.Name, err)
		}
		if slices.Contains(scopes[:i], s) {
			return nil, fmt.Errorf("token %s: scope %s is listed twice", req.Name, s)
		}
		if !tokenMayHold(req.Kind, req.Machine, s) {
			return nil, fmt.Errorf("%w: a %s token cannot hold %s", ErrForbidden, tokenLabel(req.Kind, req.Machine), s)
		}
		if req.Machine {
			continue
		}
		if !owner.Role.Has(s) {
			return nil, fmt.Errorf("%w: the role %s does not grant %s", ErrForbidden, owner.Role, s)
		}
		if req.Kind == APIToken && !userPortScope(s) && req.Port != AdminPort {
			return nil, fmt.Errorf("%w: a personal token with %s is created on the admin port only", ErrForbidden, s)
		}
	}
	return scopes, nil
}

func tokenLabel(kind TokenKind, machine bool) string {
	if machine {
		return "machine " + string(kind)
	}
	return "personal " + string(kind)
}

func scopeNames(scopes []Scope) []string {
	out := make([]string, len(scopes))
	for i, s := range scopes {
		out[i] = string(s)
	}
	slices.Sort(out)
	return out
}

// issue makes the id and secret of t, stores it with a lifetime of life, and runs before, when set, in the same
// transaction first.
func (m *Manager) issue(ctx context.Context, t store.Token, life time.Duration,
	before func(*store.Agreed, time.Time) error) (IssuedToken, error) {
	id, secret, sum, err := newToken(m.random, TokenKind(t.Kind))
	if err != nil {
		return IssuedToken{}, err
	}
	now := m.now()
	t.ID, t.SecretSHA256, t.CreatedAt, t.ExpiresAt = id, sum, now, now.Add(life)
	err = m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if before != nil {
			if err := before(a, now); err != nil {
				return err
			}
		}
		return a.CreateToken(ctx, t)
	})
	if err != nil {
		return IssuedToken{}, err
	}
	return IssuedToken{ID: id, Name: t.Name, Secret: secret, ExpiresAt: t.ExpiresAt}, nil
}

// RevokeToken revokes token id from now on. The owner of a personal token, a logged-in admin, and an operator on
// the host may revoke it; a token cannot.
func (m *Manager) RevokeToken(ctx context.Context, by Actor, id string) error {
	return m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		t, err := a.Token(ctx, id)
		if err != nil {
			return err
		}
		if !ownsToken(by, t) {
			if err := Allow(by, TokensWrite, ""); err != nil {
				return err
			}
		}
		err = a.RevokeToken(ctx, id, m.now())
		if errors.Is(err, store.ErrRevoked) && t.RevokedAt.After(m.now()) {
			return fmt.Errorf("token %s was rotated and stops working at %s; a revocation is written once and "+
				"cannot move: %w", t.Name, t.RevokedAt.Format(time.RFC3339), store.ErrRevoked)
		}
		return err
	})
}

// ownsToken reports whether by is the person who owns the personal token t.
func ownsToken(by Actor, t store.Token) bool {
	return by.person != nil && t.OwnerID != 0 && by.person.ID == t.OwnerID
}

// RotateToken replaces token id with a new token of the same kind, name, scopes, owner, and lifetime. The old token
// works for auth.token_rotation_overlap more, or stops now with endOldNow. The owner rotates a personal token; a
// machine token needs tokens.write. An admin never rotates the token of another person, because the rotation shows
// the new secret to whoever rotates.
func (m *Manager) RotateToken(ctx context.Context, by Actor, id string, endOldNow bool) (IssuedToken, error) {
	old, err := m.st.Token(ctx, id)
	if err != nil {
		return IssuedToken{}, err
	}
	switch {
	case old.OwnerID != 0 && !ownsToken(by, old):
		return IssuedToken{}, fmt.Errorf("%w: only the owner rotates a personal token; an admin can revoke it",
			ErrForbidden)
	case old.OwnerID == 0:
		if err := Allow(by, TokensWrite, ""); err != nil {
			return IssuedToken{}, err
		}
	}
	life := min(old.ExpiresAt.Sub(old.CreatedAt), m.set.TokenMaxExpiry)
	next := store.Token{Kind: old.Kind, Name: old.Name, OwnerID: old.OwnerID, Scopes: old.Scopes,
		CreatedBy: by.Name(), RotatedFrom: old.ID}
	return m.issue(ctx, next, life, func(a *store.Agreed, now time.Time) error {
		return m.endRotated(ctx, a, id, now, endOldNow)
	})
}

// endRotated checks in the transaction of the rotation that token id still works and that its owner still has
// every scope, then writes its end.
func (m *Manager) endRotated(ctx context.Context, a *store.Agreed, id string, now time.Time,
	endOldNow bool) error {
	t, err := a.Token(ctx, id)
	if err != nil {
		return err
	}
	if !t.RevokedAt.IsZero() || !now.Before(t.ExpiresAt) {
		return fmt.Errorf("token %s is revoked, rotated, or expired; create a new one", t.Name)
	}
	if t.OwnerID != 0 {
		if err := ownerKeepsScopes(ctx, a, t); err != nil {
			return err
		}
	}
	end := now.Add(m.set.TokenRotationOverlap)
	if endOldNow {
		end = now
	}
	return a.RevokeToken(ctx, id, end)
}

// ownerKeepsScopes refuses the rotation of the personal token t when its owner is disabled or the owner's role, as
// stored now, no longer grants every scope of t: the successor would hold more than its owner may do.
func ownerKeepsScopes(ctx context.Context, a *store.Agreed, t store.Token) error {
	u, err := a.User(ctx, t.OwnerID)
	if err != nil {
		return err
	}
	if u.Disabled {
		return fmt.Errorf("%w: the owner of token %s is disabled", ErrForbidden, t.Name)
	}
	role, err := ParseRole(u.Role)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	for _, s := range t.Scopes {
		if !role.Has(Scope(s)) {
			return fmt.Errorf("%w: the role %s no longer grants %s; create a new token", ErrForbidden, role, s)
		}
	}
	return nil
}
