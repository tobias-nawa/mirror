// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"net/netip"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// The errors an Authenticator returns. Any other error means the check could not run, and the request is refused.
var (
	// ErrUnauthenticated means the token is not valid: unknown, wrong, expired, or revoked.
	ErrUnauthenticated = errors.New("the token is not valid")
	// ErrForbidden means the token is valid and may not pull from the mirror.
	ErrForbidden = errors.New("the token may not pull from this mirror")
)

// Authenticator checks the tokens of the repository port. The core calls it on every request, also on a mirror
// that serves pulls without a token when the client sent one. Tokens implements it on internal/auth; the tests
// use a fake.
type Authenticator interface {
	// Authenticate checks a token as the client sent it: as a bearer token, as the password of Basic
	// authentication, or bare. It returns ErrUnauthenticated for a token that is not valid.
	Authenticate(ctx context.Context, token string) (Caller, error)
	// MayPull reports whether the caller may pull from the mirror. It returns ErrForbidden when it may not.
	MayPull(ctx context.Context, who Caller, mirror string) error
}

// Caller is a token that passed Authenticate.
type Caller struct {
	// TokenID is the id of the token, never the token: the audit log names the actor as token:<id>.
	TokenID string
	// actor is the checked token as internal/auth sees it; zero for a Caller that Tokens did not make.
	actor auth.Actor
}

// caller is who sent a request, as the audit log names it.
type caller struct {
	actor audit.Actor
	addr  netip.Addr
	// token is the checked token; the zero value for a pull without a token.
	token *Caller
}

type addrKey struct{}

// WithClientAddress returns ctx with the address of the client, as internal/server took it from the connection or
// from a trusted proxy. The audit log names a pull without a token by this address, so such a pull is refused
// without one. The zone of a link-local peer ("fe80::1%eth0") names an interface of this host, not the client, and
// the audit log refuses it, so it is dropped.
func WithClientAddress(ctx context.Context, addr netip.Addr) context.Context {
	return context.WithValue(ctx, addrKey{}, addr.Unmap().WithZone(""))
}

func clientAddress(ctx context.Context) netip.Addr {
	addr, _ := ctx.Value(addrKey{}).(netip.Addr)
	return addr
}

// Messages of the token check. They name no token.
const (
	msgAuthUnavailable = "mirror cannot check the pull token now; retry later, or tell the operator"
)

// identify checks the token before anything else (step 1 of "One package request"). A request without a token
// passes only on a mirror that serves pulls without a token, and only when the core knows the address of the
// client, which the audit log names in place of a token.
func (c *Core) identify(ctx context.Context, req ecosystem.Pull, m *mirror) (caller, ecosystem.Answer, bool) {
	addr := clientAddress(ctx)
	if req.Token.Empty() {
		if m == nil || !m.anonymous || !addr.IsValid() {
			return caller{}, ecosystem.Answer{Outcome: ecosystem.OutcomeUnauthenticated}, false
		}
		return caller{actor: audit.Client(addr), addr: addr}, ecosystem.Answer{}, true
	}
	who, err := c.auth.Authenticate(ctx, req.Token.Reveal())
	switch {
	case errors.Is(err, ErrUnauthenticated):
		return caller{}, ecosystem.Answer{Outcome: ecosystem.OutcomeUnauthenticated}, false
	case err != nil:
		c.logger.Error("the token check failed", "cause", authFailure(err))
		return caller{}, refuse(ecosystem.Request{}, codeAuthUnavailable, msgAuthUnavailable), false
	case who.TokenID == "":
		c.logger.Error("the token check returned a caller without a token id")
		return caller{}, refuse(ecosystem.Request{}, codeAuthUnavailable, msgAuthUnavailable), false
	}
	return caller{actor: audit.Token(who.TokenID), addr: addr, token: &who}, ecosystem.Answer{}, true
}

// permit checks that the token may pull from m (step 2). A pull without a token passed identify only on a mirror
// that serves such pulls.
func (c *Core) permit(ctx context.Context, who caller, m *mirror) (ecosystem.Answer, bool) {
	if who.token == nil {
		return ecosystem.Answer{}, true
	}
	err := c.auth.MayPull(ctx, *who.token, m.name)
	switch {
	case err == nil:
		return ecosystem.Answer{}, true
	case errors.Is(err, ErrForbidden):
		return ecosystem.Answer{Outcome: ecosystem.OutcomeDenied}, false
	}
	c.logger.Error("the permission check failed", "mirror", m.name, "cause", authFailure(err))
	return refuse(ecosystem.Request{}, codeAuthUnavailable, msgAuthUnavailable), false
}
