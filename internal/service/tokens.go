// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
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

// The token and account changes of the web UIs (docs/screens/tokens.md, docs/screens/users-roles.md). No API route
// creates, rotates, or revokes a token or changes an account (docs/concepts/05-roles-and-auth.md, "Tokens"); the
// web UIs and the command line do. Each call runs the check of internal/auth with the person of the session, so a
// person never does more than the role allows, and each change writes its audit log entry in its transaction.

// TokenRequest is a token that a person of a web UI asks for.
type TokenRequest struct {
	Kind string
	Name string
	// Machine makes a token that belongs to nobody: admin only.
	Machine bool
	// Scopes of an API token; Mirrors of a pull token, empty for every mirror.
	Scopes, Mirrors []string
	// Lifetime is the time until the token expires; 0 takes auth.token_expiry.
	Lifetime time.Duration
}

// IssuedToken is a new token; its secret is shown once.
type IssuedToken = auth.IssuedToken

// LifetimeError refuses the lifetime of a new token.
type LifetimeError = auth.LifetimeError

// TokenForm is what the form of a new token offers: the scopes an API token may carry, the mirrors of a pull token,
// and the lifetime, auth.token_expiry filled in and auth.token_max_expiry at most.
type TokenForm struct {
	// Pull is set when the person may hold a pull token, or for a machine token.
	Pull          bool
	Scopes        []string
	Mirrors       []string
	Lifetime, Max time.Duration
}

// TokenForm returns the form of a new token of the person of who, or of a machine token.
func (w *Web) TokenForm(who APICaller, machine bool) TokenForm {
	p, _ := sessionPerson(who)
	f := TokenForm{Pull: machine || p.Role.Has(auth.Pull), Mirrors: w.MirrorNames()}
	for _, s := range auth.TokenScopes(p.Role, machine, who.authPort()) {
		f.Scopes = append(f.Scopes, string(s))
	}
	if w.api != nil {
		a := w.api.Settings().Auth
		f.Lifetime, f.Max = a.TokenExpiry, a.TokenMaxExpiry
	}
	return f
}

// OwnTokens returns the tokens of the person of who, newest first, in every state.
func (w *Web) OwnTokens(ctx context.Context, who APICaller) ([]TokenView, error) {
	p, err := sessionPerson(who)
	if err != nil {
		return nil, err
	}
	tokens, err := w.api.st.Tokens(ctx)
	if err != nil {
		return nil, w.api.readFailed("the tokens", err)
	}
	now := w.api.now()
	var out []TokenView
	for i := len(tokens) - 1; i >= 0; i-- {
		if t := tokens[i]; t.OwnerID == p.ID {
			out = append(out, ViewToken(t, &UserRef{ID: p.ID, Name: p.Name}, now))
		}
	}
	return out, nil
}

// CreateToken creates a token for the person of who, or a machine token on the admin web UI. Each mirror of a pull
// token must exist.
func (w *Web) CreateToken(ctx context.Context, who APICaller, req TokenRequest) (IssuedToken, error) {
	person := sessionPerson
	if req.Machine {
		person = adminPerson
	}
	if _, err := person(who); err != nil {
		return IssuedToken{}, err
	}
	for _, m := range req.Mirrors {
		if w.api.Settings().Mirrors[m] == nil {
			return IssuedToken{}, NewProblem(ProblemInvalidRequest, "the mirror "+m+" does not exist")
		}
	}
	scopes := make([]auth.Scope, 0, len(req.Scopes))
	for _, s := range req.Scopes {
		scopes = append(scopes, auth.Scope(s))
	}
	t, err := w.m.CreateToken(ctx, who.actor, auth.TokenRequest{Kind: auth.TokenKind(req.Kind), Name: req.Name,
		Machine: req.Machine, Scopes: scopes, Mirrors: req.Mirrors, Lifetime: req.Lifetime, Port: who.authPort()})
	return t, w.refused("create a token", err)
}

// RotateToken creates the successor of token id and shows its secret once; the old token works for the overlap.
func (w *Web) RotateToken(ctx context.Context, who APICaller, id string) (IssuedToken, error) {
	if _, err := sessionPerson(who); err != nil {
		return IssuedToken{}, err
	}
	t, err := w.m.RotateToken(ctx, who.actor, id)
	return t, w.refused("rotate a token", err)
}

// RevokeToken revokes token id from the next request.
func (w *Web) RevokeToken(ctx context.Context, who APICaller, id string) error {
	if _, err := sessionPerson(who); err != nil {
		return err
	}
	return w.refused("revoke a token", w.m.RevokeToken(ctx, who.actor, id))
}

// sessionPerson returns the person of a web UI session; a token gets forbidden.
func sessionPerson(who APICaller) (auth.Person, error) {
	if _, isToken := who.actor.Token(); !isToken {
		if p, ok := who.actor.Person(); ok {
			return p, nil
		}
	}
	return auth.Person{}, NewProblem(ProblemForbidden, "only a logged-in person does this, never a token")
}

// authPort is the port of who as internal/auth names it.
func (c APICaller) authPort() auth.Port {
	if c.port == AdminAPIPort {
		return auth.AdminPort
	}
	return auth.UserPort
}

// refused turns an error of internal/auth into a problem. Input that breaks a rule and a change that the rules
// forbid get the message of auth, which holds no secret. Any other error is a failure of the server: the log gets
// its category, never its text, which can carry the input of the call.
func (w *Web) refused(call string, err error) error {
	var le *auth.LifetimeError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &le):
		return NewProblem(ProblemInvalidRequest, fmt.Sprintf("expires after %s; at most %s",
			config.FormatDuration(le.Lifetime), config.FormatDuration(le.Max)))
	case errors.Is(err, store.ErrNotFound):
		return NewProblem(ProblemNotFound, "it does not exist; reload the page")
	case errors.Is(err, auth.ErrLastAdmin):
		return NewProblem(ProblemWrongState, err.Error())
	case errors.Is(err, auth.ErrInvalid), errors.Is(err, auth.ErrPasswordRule):
		return NewProblem(ProblemInvalidRequest, err.Error())
	case errors.Is(err, auth.ErrForbidden):
		return NewProblem(ProblemForbidden, err.Error())
	case errors.Is(err, auth.ErrUnavailable):
		return NewProblem(ProblemAuthUnavailable, "mirror cannot reach the accounts now; nothing changed")
	}
	w.log.Error("a change in the web UI failed", "category", "web-ui", "call", call)
	return NewProblem(ProblemInternal, "the change failed; nothing changed; the log of the node has the details")
}

// The settings that the forms of the web UIs show beside the operations.

// MirrorNames returns the names of the mirrors of the settings in force, sorted, for the lists of a form.
func (w *Web) MirrorNames() []string {
	if w.api == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(w.api.Settings().Mirrors))
}

// MirrorType returns the package type of the mirror name of the settings in force, and "" for a mirror that does
// not exist.
func (w *Web) MirrorType(name string) string {
	if w.api == nil {
		return ""
	}
	if m := w.api.Settings().Mirrors[name]; m != nil {
		return m.Type
	}
	return ""
}

// ApproveOwnRequest is policy.approve_own_request: while it is on, a person may approve the own request and grant
// an exemption without a request.
func (w *Web) ApproveOwnRequest() bool {
	if w.api == nil {
		return false
	}
	on := w.api.Settings().Policy.ApproveOwnRequest
	return on != nil && *on
}

// MirrorForm is what the mirror pages show beside the operations: the package types a mirror may have, the port of
// the repository, whether the repository port listens on an address that is not loopback, and whether
// database.ignore_settings keeps the mirrors of the database out.
type MirrorForm struct {
	Types          []string
	RepositoryPort int
	OpenRepository bool
	IgnoreSettings bool
}

// MirrorForm returns the settings in force that the mirror pages show.
func (w *Web) MirrorForm() MirrorForm {
	f := MirrorForm{Types: config.PackageTypes()}
	if w.api != nil {
		s := w.api.Settings()
		f.RepositoryPort, f.IgnoreSettings = s.Repository.Port, s.Database.IgnoreSettings
		f.OpenRepository = slices.ContainsFunc(s.Repository.Addresses, func(a netip.Addr) bool { return !a.IsLoopback() })
	}
	return f
}
