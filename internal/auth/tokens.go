// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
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
	// Mirrors limit a pull token to these mirrors; empty means every mirror. An API token has none. The caller
	// checks that each mirror exists.
	Mirrors []string
	// Lifetime is the time until the token expires; 0 takes auth.token_expiry.
	Lifetime time.Duration
	// Port is where the request came from. A personal API token with a scope other than packages.read and
	// exemptions.request is created on the admin port only.
	Port Port
}

// IssuedToken is a new token. Secret is shown once and never again.
type IssuedToken struct {
	ID   string
	Name string
	Kind TokenKind
	// Scopes and Mirrors are as stored, sorted; Mirrors is empty for every mirror.
	Scopes    []string
	Mirrors   []string
	Secret    Secret
	ExpiresAt time.Time
	// RotatedFrom is the old token of a rotation, and OldWorksUntil the end of its overlap; both are empty for a
	// new token.
	RotatedFrom   string
	OldWorksUntil time.Time
}

// LifetimeError refuses the lifetime of a new token: below 0 or over auth.token_max_expiry. It wraps ErrInvalid. The
// caller names the durations in the form it shows, such as the form of the config file.
type LifetimeError struct {
	Name          string
	Lifetime, Max time.Duration
}

func (e *LifetimeError) Error() string {
	return fmt.Sprintf("token %s: the lifetime is not allowed; it must be up to auth.token_max_expiry", e.Name)
}

// Unwrap returns ErrInvalid.
func (e *LifetimeError) Unwrap() error { return ErrInvalid }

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
	mirrors, err := tokenMirrors(req)
	if err != nil {
		return IssuedToken{}, err
	}
	life := req.Lifetime
	if life == 0 {
		life = m.settings().TokenExpiry
	}
	if life < 0 || life > m.settings().TokenMaxExpiry {
		return IssuedToken{}, &LifetimeError{Name: req.Name, Lifetime: life, Max: m.settings().TokenMaxExpiry}
	}
	t := store.Token{Kind: string(req.Kind), Name: req.Name, OwnerID: owner.ID, Scopes: scopeNames(scopes),
		Mirrors: mirrors, CreatedBy: by.Name()}
	return m.issue(ctx, t, life, func(a *store.Agreed, t store.Token) error {
		if !req.Machine {
			if _, err := ownerMayHoldToken(ctx, a, owner.ID, t.Name); err != nil {
				return err
			}
		}
		return m.record(ctx, a, by, KindTokenCreate, nil, tokenNotes(t)...)
	})
}

// ownerMayHoldToken refuses a new personal token, also by rotation, while its owner is disabled or must first
// change the password an admin set. It reads the owner in the transaction of the token, so a change of the owner
// cannot slip in between. It returns the owner.
func ownerMayHoldToken(ctx context.Context, a *store.Agreed, ownerID int64, name string) (store.User, error) {
	u, err := a.User(ctx, ownerID)
	if err != nil {
		return store.User{}, err
	}
	switch {
	case u.Disabled:
		return store.User{}, fmt.Errorf("%w: the owner of token %s is disabled", ErrForbidden, name)
	case u.MustChangePassword:
		return store.User{}, fmt.Errorf("%w: user %s must change the password an admin set before creating a "+
			"token", ErrForbidden, u.Name)
	}
	return u, nil
}

// tokenMirrors checks the mirrors of req: only a pull token has them, each once, each with the form of a mirror
// name of the config file.
func tokenMirrors(req TokenRequest) ([]string, error) {
	if len(req.Mirrors) > 0 && req.Kind != PullToken {
		return nil, invalidf("token %s: only a pull token is limited to mirrors", req.Name)
	}
	out := slices.Clone(req.Mirrors)
	slices.Sort(out)
	for i, m := range out {
		if !validMirrorName(m) {
			return nil, invalidf("token %s: %q is not a mirror name", req.Name, m)
		}
		if i > 0 && out[i-1] == m {
			return nil, invalidf("token %s: mirror %s is listed twice", req.Name, m)
		}
	}
	return out, nil
}

// validMirrorName reports whether s has the form of a mirror name: 1 to 63 characters a to z, 0 to 9, and -, not
// at the start or end, as the config file and the schema require.
func validMirrorName(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// tokenCreator returns the owner of a new token: the person of the session, or nobody for a machine token.
func tokenCreator(by Actor, machine bool) (Person, error) {
	if err := noBreakGlass(by); err != nil {
		return Person{}, err
	}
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
			return nil, invalidf("token %s: an API token needs at least one scope", req.Name)
		}
	default:
		return nil, invalidf("token %s: unknown kind %q; want pull or api", req.Name, req.Kind)
	}
	for i, s := range scopes {
		if _, err := ParseScope(string(s)); err != nil {
			return nil, invalidf("token %s: %v", req.Name, err)
		}
		if slices.Contains(scopes[:i], s) {
			return nil, invalidf("token %s: scope %s is listed twice", req.Name, s)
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

// issue makes the id and secret of t and stores it with a lifetime of life. after runs in the same transaction
// with the stored token, which holds no secret, and writes its audit log entry.
func (m *Manager) issue(ctx context.Context, t store.Token, life time.Duration,
	after func(a *store.Agreed, t store.Token) error) (IssuedToken, error) {
	id, secret, sum, err := newToken(m.random, TokenKind(t.Kind))
	if err != nil {
		return IssuedToken{}, err
	}
	now := m.now()
	t.ID, t.SecretSHA256, t.CreatedAt, t.ExpiresAt = id, sum, now, now.Add(life)
	err = m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if err := a.CreateToken(ctx, t); err != nil {
			return err
		}
		return after(a, t)
	})
	if err != nil {
		return IssuedToken{}, err
	}
	return IssuedToken{ID: id, Name: t.Name, Kind: TokenKind(t.Kind), Scopes: t.Scopes, Mirrors: t.Mirrors,
		Secret: secret, ExpiresAt: t.ExpiresAt}, nil
}

// RevokeToken revokes token id from now on, and with it every token before it in its rotation chain that still
// works in the overlap of its rotation. The owner of a personal token, an admin logged in on the admin port, and an
// operator on the host may revoke it; a token cannot.
func (m *Manager) RevokeToken(ctx context.Context, by Actor, id string) error {
	return m.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		t, err := a.Token(ctx, id)
		if err != nil {
			return err
		}
		if err := ownOffAdminPort(by, t); err != nil {
			return err
		}
		if !ownsToken(by, t) {
			if err := Allow(by, TokensWrite, ""); err != nil {
				return err
			}
		}
		now := m.now()
		if err := a.RevokeToken(ctx, id, now); err != nil {
			return err
		}
		if err := m.record(ctx, a, by, KindTokenRevoke, nil, tokenNotes(t)...); err != nil {
			return err
		}
		return m.revokeInGrace(ctx, a, by, t, now)
	})
}

// revokeInGrace follows the rotation chain back from token last and revokes each token that still works in the
// overlap of its rotation, each with its own entry. A revocation stops every secret of the token: the stolen secret
// may be the older one.
func (m *Manager) revokeInGrace(ctx context.Context, a *store.Agreed, by Actor, last store.Token,
	now time.Time) error {
	// The chain has no loop: rotated_from names a token that existed before and never changes.
	for id := last.RotatedFrom; id != ""; {
		t, err := a.Token(ctx, id)
		if err != nil {
			return err
		}
		if t.RevokedAt.IsZero() && now.Before(t.GraceUntil) {
			if err := a.RevokeToken(ctx, id, now); err != nil {
				return err
			}
			if err := m.recordRevoke(ctx, a, by, id, Note{Name: "revoked_with", Value: last.ID}); err != nil {
				return err
			}
		}
		id = t.RotatedFrom
	}
	return nil
}

// recordRevoke writes the token.revoke entry of token id, which another change revoked; cause names that change.
func (m *Manager) recordRevoke(ctx context.Context, a *store.Agreed, by Actor, id string, cause Note) error {
	t, err := a.Token(ctx, id)
	if err != nil {
		return err
	}
	return m.record(ctx, a, by, KindTokenRevoke, nil, append(tokenNotes(t), cause)...)
}

// noBreakGlass refuses the break-glass admin: the account is for an emergency session of at most 1 hour, and a
// token it made would outlive the rotation of its secret (docs/concepts/05-roles-and-auth.md).
func noBreakGlass(by Actor) error {
	if by.person != nil && by.person.BreakGlass {
		return fmt.Errorf("%w: the break-glass admin creates no token; log in with a personal account", ErrForbidden)
	}
	return nil
}

// ownOffAdminPort refuses a person a change of a token that the person does not own, unless the session of the
// person is one of the admin port: a security admin or admin who logs in on the user port gets only what the user
// port offers (docs/concepts/05-roles-and-auth.md), and that is the own tokens. The port is the one the session
// check wrote into the origin of by, so a person without it gets the user port.
func ownOffAdminPort(by Actor, t store.Token) error {
	if by.person != nil && !ownsToken(by, t) && by.origin.Port != AdminPort {
		return fmt.Errorf("%w: the token of another owner or a machine token changes on the admin port only",
			ErrForbidden)
	}
	return nil
}

// ownsToken reports whether by is the person who owns the personal token t.
func ownsToken(by Actor, t store.Token) bool {
	return by.person != nil && t.OwnerID != 0 && by.person.ID == t.OwnerID
}

// RotateToken replaces token id with a new token of the same kind, name, scopes, mirrors, owner, and lifetime. The
// old token works for auth.token_rotation_overlap more, unless it is revoked. The owner rotates a personal token; a
// machine token needs tokens.write and, for a person, a session of the admin port. An admin never rotates the token
// of another person, because the rotation shows the new secret to whoever rotates.
func (m *Manager) RotateToken(ctx context.Context, by Actor, id string) (IssuedToken, error) {
	if err := noBreakGlass(by); err != nil {
		return IssuedToken{}, err
	}
	old, err := m.st.Token(ctx, id)
	if err != nil {
		return IssuedToken{}, err
	}
	if err := heldByNoToken(old); err != nil {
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
		if err := ownOffAdminPort(by, old); err != nil {
			return IssuedToken{}, err
		}
	}
	life := min(old.ExpiresAt.Sub(old.CreatedAt), m.settings().TokenMaxExpiry)
	next := store.Token{Kind: old.Kind, Name: old.Name, OwnerID: old.OwnerID, Scopes: old.Scopes,
		Mirrors: old.Mirrors, CreatedBy: by.Name(), RotatedFrom: old.ID}
	var until time.Time
	tk, err := m.issue(ctx, next, life, func(a *store.Agreed, t store.Token) error {
		if err := m.endRotated(ctx, a, id, t.ID, t.CreatedAt); err != nil {
			return err
		}
		until = t.CreatedAt.Add(m.settings().TokenRotationOverlap)
		grace := until.UTC().Format(time.RFC3339)
		return m.record(ctx, a, by, KindTokenRotate, nil, append(tokenNotes(t),
			Note{Name: "rotated_from", Value: id}, Note{Name: "old_works_until", Value: grace})...)
	})
	if err != nil {
		return IssuedToken{}, err
	}
	tk.RotatedFrom, tk.OldWorksUntil = id, until
	return tk, nil
}

// endRotated checks in the transaction of the rotation that token id still works and that its owner still has
// every scope, then writes its successor nextID and the end of its overlap.
func (m *Manager) endRotated(ctx context.Context, a *store.Agreed, id, nextID string, now time.Time) error {
	t, err := a.Token(ctx, id)
	if err != nil {
		return err
	}
	if !t.RevokedAt.IsZero() || t.ReplacedBy != "" || !now.Before(t.ExpiresAt) {
		return invalidf("token %s is revoked, rotated, or expired; create a new one", t.Name)
	}
	if t.OwnerID != 0 {
		if err := ownerKeepsScopes(ctx, a, t); err != nil {
			return err
		}
	}
	return a.MarkRotated(ctx, id, nextID, now.Add(m.settings().TokenRotationOverlap))
}

// ownerKeepsScopes refuses the rotation of the personal token t when its owner may hold no new token or the owner's
// role, as stored now, no longer grants every scope of t: the successor would hold more than its owner may do.
func ownerKeepsScopes(ctx context.Context, a *store.Agreed, t store.Token) error {
	u, err := ownerMayHoldToken(ctx, a, t.OwnerID, t.Name)
	if err != nil {
		return err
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

// heldByNoToken refuses the rotation of token t when it holds a scope that no token may hold, such as alerts.write
// in a row an older build wrote: its successor would carry the scope on, and the database refuses it.
func heldByNoToken(t store.Token) error {
	for _, s := range t.Scopes {
		if personOnly(Scope(s)) {
			return fmt.Errorf("%w: token %s holds %s, which no token may hold; revoke it and create a new token",
				ErrForbidden, t.Name, s)
		}
	}
	return nil
}
