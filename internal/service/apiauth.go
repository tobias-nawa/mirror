// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
)

// sessionCookies are the names of the session cookies of mirror (docs/concepts/05-roles-and-auth.md, "Sessions"):
// with the __Host- prefix on a port with TLS, without it on a port in plain HTTP mode.
var sessionCookies = []string{"__Host-mirror_user", "__Host-mirror_admin", "mirror_user", "mirror_admin"}

// Credentials are what an API request carries for the check of its caller.
type Credentials struct {
	Port APIPort
	// Authorization holds the values of every Authorization header of the request.
	Authorization []string
	// Cookie holds the lines of every Cookie header of the request. They are split as the web UI splits them, and
	// only the names are read.
	Cookie []string
	// Weight is the number of requests the call counts as for the token rate; 0 counts as 1.
	Weight int
}

// APICaller is the caller of an operation on one port: an API token that passed Authenticate, the person of a web
// UI session that passed the session check (Web.Caller), or the operator of the host on the local socket
// (HostCaller). A web UI, its API, and a command on the host call the same operations
// (docs/concepts/06-architecture.md, "One change by a user and by an admin").
type APICaller struct {
	actor auth.Actor
	port  APIPort
	// local and notes name the operator of the host in the audit log: local:<name>, with the notes uid or sid and
	// pid of the call.
	local audit.Actor
	notes []audit.Note
}

// HostCaller is the operator of the host on the local socket as the caller of an operation of the API, for the host
// commands (docs/concepts/11-host-operation.md, "What goes to the audit log"). by is an auth.LocalActor, as and notes
// are what the audit log names; any other actor gives a caller that every operation refuses.
func HostCaller(by auth.Actor, as audit.Actor, notes []audit.Note) APICaller {
	if !by.IsLocal() {
		return APICaller{}
	}
	return APICaller{actor: by, local: as, notes: slices.Clone(notes)}
}

// hostScopes are the scopes of the operations that the operator of the host runs through HostCaller: those of the
// host commands that exist (docs/concepts/11-host-operation.md, The command list). Every other operation refuses
// the operator, so a new host command adds its scope here on purpose.
var hostScopes = []string{"quarantine.read", "quarantine.write"}

// key is who in the limits per caller: the token id, else the actor of the audit log, user:<id> for the person of a
// session and local:<name> for the operator of the host.
func (c APICaller) key() string {
	if id := c.TokenID(); id != "" {
		return id
	}
	return c.AuditActor().String()
}

// TokenID is the id of the token, and "" for the person of a session.
func (c APICaller) TokenID() string {
	t, _ := c.actor.Token()
	return t.ID
}

// AuditActor names the caller in the audit log and in the rows that record their author: token:<id> for a token,
// user:<id> for the person of a session, and local:<name> for the operator of the host.
func (c APICaller) AuditActor() audit.Actor {
	if c.actor.IsLocal() {
		return c.local
	}
	if p, ok := c.actor.Person(); ok {
		if _, isToken := c.actor.Token(); !isToken {
			return audit.User(p.ID)
		}
	}
	return audit.Token(c.TokenID())
}

// checked reports whether the caller passed the check of a token or of a session.
func (c APICaller) checked() bool {
	if _, ok := c.actor.Token(); ok {
		return true
	}
	_, ok := c.actor.Person()
	return ok
}

// Messages of the check of the caller. They name no token and nothing the client sent.
const (
	msgNoToken      = "the request has no API token; send one in the Authorization header as a bearer token"
	msgBadToken     = "the API token is not valid: it is unknown, malformed, or wrong; send a valid API token"
	msgUnreadable   = "the Authorization header cannot be read; send one header with Bearer and the API token"
	msgPullToken    = "a pull token works only on the repository port; send an API token"
	msgCheckDown    = "mirror cannot check the token now; retry later, or tell the operator"
	msgSessionOnAPI = "the request carries a session cookie of mirror; the API takes only tokens, so send the " +
		"request without cookies"
	msgBadCookie = "the Cookie header of the request has no cookie name; the API takes only tokens, so send the " +
		"request without cookies"
	msgNoAddress = "mirror cannot tell the address of the client, which the lockout and the audit log need"
)

// Public runs the checks that come before the credential on a route without a token: the address of the client
// and its lockout, the session cookie, and setup mode. A token that is sent is not checked.
func (a *API) Public(ctx context.Context, cred Credentials) error {
	// Like identify on the repository port: without an address, failures cannot be counted per client.
	if !clientAddress(ctx).IsValid() {
		a.logger.Error("an API request has no client address")
		return NewProblem(ProblemUnauthenticated, msgNoAddress)
	}
	if err := a.locked(ctx); err != nil {
		return err
	}
	if len(cred.Cookie) > 0 {
		// A part without a name may be a session cookie to a client, and a header without any part hides nothing
		// that a check could see; both are refused like a session cookie.
		if mayHoldSession(cred.Cookie) {
			return NewProblem(ProblemSessionOnAPI, msgSessionOnAPI)
		}
		if len(cookieParts(cred.Cookie)) == 0 {
			return NewProblem(ProblemSessionOnAPI, msgBadCookie)
		}
	}
	return a.setupMode(ctx)
}

// Authenticate checks the caller of an API request, in this order: the lockout of the client address, the
// session cookie, setup mode, the token, the port, and the token rate. Only a credential that fails counts toward
// the lockout: a request without one does not, and neither does an ended token whose secret was right, because
// its caller knows the secret and guesses nothing (docs/concepts/08-api.md, "Limits").
func (a *API) Authenticate(ctx context.Context, cred Credentials) (APICaller, error) {
	if err := a.Public(ctx, cred); err != nil {
		return APICaller{}, err
	}
	raw, present, ok := bearerOrBasic(cred.Authorization)
	switch {
	case !present:
		return APICaller{}, NewProblem(ProblemUnauthenticated, msgNoToken)
	case !ok:
		return APICaller{}, a.failed(ctx, msgUnreadable)
	}
	actor, err := a.accounts.Authenticate(ctx, raw)
	var ended *auth.EndedError
	switch {
	case errors.As(err, &ended):
		return APICaller{}, NewProblem(ProblemUnauthenticated, ended.Error())
	case errors.Is(err, auth.ErrUnauthenticated):
		return APICaller{}, a.failed(ctx, msgBadToken)
	case err != nil:
		a.logger.Error("the API token check failed", "cause", authFailure(err))
		return APICaller{}, NewProblem(ProblemAuthUnavailable, msgCheckDown)
	}
	port := auth.UserPort
	if cred.Port == AdminAPIPort {
		port = auth.AdminPort
	}
	if !auth.TokenUsableOn(actor, port) {
		return APICaller{}, a.failed(ctx, msgPullToken)
	}
	who := APICaller{actor: actor, port: cred.Port}
	if wait := a.rate.take(who.key(), max(cred.Weight, 1), a.now()); wait > 0 {
		return APICaller{}, &Problem{Code: ProblemRateLimited, RetryAfter: wait,
			Detail: "this token made more requests than api.rate_limit allows on this node; wait and send again"}
	}
	return who, nil
}

// locked returns rate-limited while the client address is locked out.
func (a *API) locked(ctx context.Context) error {
	if wait := a.lock.locked(clientAddress(ctx), a.now()); wait > 0 {
		return &Problem{Code: ProblemRateLimited, RetryAfter: wait,
			Detail: "too many requests from this address had a credential that failed; wait and send again"}
	}
	return nil
}

// failed counts a failed credential of the client address and returns unauthenticated.
func (a *API) failed(ctx context.Context, msg string) error {
	a.lock.fail(clientAddress(ctx), a.now())
	return NewProblem(ProblemUnauthenticated, msg)
}

// Require returns nil when who holds one of scopes, and forbidden that names them otherwise. A personal token
// never does more than its owner may do now, and the person of a session does what the role allows; a scope that
// this version does not know grants nothing.
func (a *API) Require(who APICaller, scopes ...string) error {
	if !who.checked() && !who.actor.IsLocal() {
		return NewProblem(ProblemForbidden, "the caller was not checked by the API")
	}
	if who.actor.IsLocal() {
		return requireHost(who, scopes)
	}
	for _, s := range scopes {
		if auth.Allow(who.actor, auth.Scope(s), "") == nil {
			return nil
		}
	}
	if len(scopes) == 0 {
		return nil
	}
	return NewProblem(ProblemForbidden, "this operation needs a token with the scope "+
		strings.Join(scopes, " or ")+"; use a token that has it")
}

// requireHost is Require for the operator of the host: only a scope of hostScopes counts, and an operation without
// one refuses the operator.
func requireHost(who APICaller, scopes []string) error {
	for _, s := range scopes {
		if slices.Contains(hostScopes, s) && auth.Allow(who.actor, auth.Scope(s), "") == nil {
			return nil
		}
	}
	return NewProblem(ProblemForbidden, "this operation does not run for the operator of the host; use the admin API")
}

func hasSessionCookie(names []string) bool {
	for _, n := range names {
		if slices.Contains(sessionCookies, n) {
			return true
		}
	}
	return false
}

// bearerOrBasic reads the API token from the Authorization headers: a bearer token (RFC 6750, section 2.1) or the
// password of Basic authentication (RFC 7617), whose user name is not checked. present is false without a header;
// ok is false for two headers or one that cannot be read. Unlike the repository port, the API takes no bare token.
func bearerOrBasic(values []string) (token string, present, ok bool) {
	switch len(values) {
	case 0:
		return "", false, false
	case 1:
	default:
		return "", true, false
	}
	scheme, cred, found := strings.Cut(values[0], " ")
	if !found {
		return "", true, false
	}
	cred = strings.Trim(cred, " ")
	// The scheme is case-insensitive (RFC 9110, section 11.1).
	switch {
	case strings.EqualFold(scheme, "Bearer"):
		return cred, true, cred != "" && isToken68(cred)
	case strings.EqualFold(scheme, "Basic"):
		tok, ok := basicSecond(cred)
		return tok, true, ok
	}
	return "", true, false
}

// isToken68 checks the token68 syntax of RFC 9110, section 11.2: letters, digits, "-._~+/", then "=" for padding.
func isToken68(s string) bool {
	body := strings.TrimRight(s, "=")
	if body == "" {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		alnum := ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9')
		if !alnum && strings.IndexByte("-._~+/", c) < 0 {
			return false
		}
	}
	return true
}

// basicSecond decodes the "user-id:second-part" credentials of Basic authentication and returns the second part,
// which on the API is always a token, never a password of a person. RFC 7617, section 2: the user id has no colon,
// so the first colon ends it, and neither part has a control character.
func basicSecond(cred string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(cred)
	if err != nil {
		return "", false
	}
	_, second, ok := strings.Cut(string(raw), ":")
	if !ok || second == "" {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", false
		}
	}
	return second, true
}
