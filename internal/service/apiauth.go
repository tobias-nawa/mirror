// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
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

// APICaller is an API token that passed Authenticate on one port.
type APICaller struct {
	actor auth.Actor
	port  APIPort
}

// TokenID is the id of the token; the audit log names the caller as token:<id>.
func (c APICaller) TokenID() string {
	t, _ := c.actor.Token()
	return t.ID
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
	if err := cookieProblem(cred.Cookie); err != nil {
		return err
	}
	return a.setupMode(ctx)
}

// cookieProblem refuses the Cookie headers of a request that takes only tokens when they may carry a session.
func cookieProblem(lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	// A part without a name may be a session cookie to a client, and a header without any part hides nothing that
	// a check could see; both are refused like a session cookie.
	if mayHoldSession(lines) {
		return NewProblem(ProblemSessionOnAPI, msgSessionOnAPI)
	}
	if len(cookieParts(lines)) == 0 {
		return NewProblem(ProblemSessionOnAPI, msgBadCookie)
	}
	return nil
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
	if wait := a.rate.take(who.TokenID(), max(cred.Weight, 1), a.now()); wait > 0 {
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
// never does more than its owner may do now; a scope that this version does not know grants nothing.
func (a *API) Require(who APICaller, scopes ...string) error {
	if _, ok := who.actor.Token(); !ok {
		return NewProblem(ProblemForbidden, "the caller was not checked by the API")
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

// Messages of the metrics port. They name no token.
const (
	msgMetricsKind  = "the metrics port takes an API token with the scope metrics.read; send one"
	msgMetricsScope = "this token lacks the scope metrics.read, which the metrics port needs"
	msgMetricsRate  = "this token asked for the metrics more than 12 times in a minute; wait and ask again"
	msgMetricsGate  = "this token has 2 scrapes running; wait for one to end"
)

// CheckMetrics checks the caller of a scrape of the metrics port (docs/concepts/12-alerts-and-metrics.md, "The
// metrics port"): the lockout of the client address, the session cookie, an API token with metrics.read as bearer
// token or Basic password, and the limits of the token, 12 scrapes a minute and 2 at the same time. Setup mode does
// not refuse a scrape: the operator creates the token on the host, and a node in setup is worth watching. It
// returns the function that ends the scrape. A failed credential counts toward the lockout and writes a login.fail
// entry; a refusal while the address is locked writes one entry a minute, and SweepRefused the rest.
func (a *API) CheckMetrics(ctx context.Context, cred Credentials) (func(), error) {
	if !clientAddress(ctx).IsValid() {
		a.logger.Error("a scrape has no client address")
		return nil, NewProblem(ProblemUnauthenticated, msgNoAddress)
	}
	if err := a.locked(ctx); err != nil {
		if ok, skipped := a.refused.take(clientAddress(ctx), a.now()); ok {
			a.auditRefused(ctx, clientAddress(ctx), "locked", skipped+1)
		}
		return nil, err
	}
	if err := cookieProblem(cred.Cookie); err != nil {
		return nil, err
	}
	raw, present, ok := bearerOrBasic(cred.Authorization)
	switch {
	case !present:
		return nil, NewProblem(ProblemUnauthenticated, msgNoToken)
	case !ok:
		return nil, a.metricsFailed(ctx, msgUnreadable)
	}
	actor, err := a.accounts.Authenticate(ctx, raw)
	var ended *auth.EndedError
	switch {
	case errors.As(err, &ended):
		return nil, NewProblem(ProblemUnauthenticated, ended.Error())
	case errors.Is(err, auth.ErrUnauthenticated):
		return nil, a.metricsFailed(ctx, msgBadToken)
	case err != nil:
		a.logger.Error("the token check of a scrape failed", "cause", authFailure(err))
		return nil, NewProblem(ProblemAuthUnavailable, msgCheckDown)
	}
	if t, _ := actor.Token(); t.Kind != auth.APIToken {
		return nil, a.metricsFailed(ctx, msgMetricsKind)
	}
	if !auth.TokenUsableOn(actor, auth.MetricsPort) {
		return nil, NewProblem(ProblemForbidden, msgMetricsScope)
	}
	return a.enterScrape(APICaller{actor: actor}.TokenID())
}

// enterScrape takes one scrape of the token key from its limits and returns the function that ends it. The limit
// of scrapes at the same time comes first, so a scrape it refuses takes nothing from the budget of the minute.
func (a *API) enterScrape(key string) (func(), error) {
	if !a.metricsGate.enter(key) {
		return nil, &Problem{Code: ProblemRateLimited, RetryAfter: 1, Detail: msgMetricsGate}
	}
	if wait := a.metricsRate.take(key, 1, a.now()); wait > 0 {
		a.metricsGate.leave(key)
		return nil, &Problem{Code: ProblemRateLimited, RetryAfter: wait, Detail: msgMetricsRate}
	}
	return func() { a.metricsGate.leave(key) }, nil
}

// metricsFailed counts a failed credential of a scrape toward the lockout, writes its entry, and returns
// unauthenticated.
func (a *API) metricsFailed(ctx context.Context, msg string) error {
	err := a.failed(ctx, msg)
	a.auditRefused(ctx, clientAddress(ctx), "failed", 1)
	return err
}

// SweepRefused writes the entries of the refusals of locked clients that no entry carries yet, once their minute
// is over, so the count reaches the audit log when the flood stops (as the end of a login wait does). The node runs
// it in a sweep.
func (a *API) SweepRefused(ctx context.Context) {
	for _, p := range a.refused.due(a.now()) {
		a.auditRefused(ctx, p.addr, "locked", p.count)
	}
}

// auditRefused writes the login.fail entry of refused credentials of the metrics port: the client by its address,
// no port, since the audit log has none for the metrics port, and the notes port, method, result, and the number of
// refusals the entry stands for when it is more than one. A failed write is logged; the request is refused anyway.
func (a *API) auditRefused(ctx context.Context, addr netip.Addr, result string, refused int) {
	ev := audit.Event{Time: a.now().UTC(), Kind: audit.LoginFail, Actor: audit.Client(addr), Port: audit.NoPort,
		Address: addr, Notes: []audit.Note{{Name: "port", Value: "metrics"}, {Name: "method", Value: "token"},
			{Name: "result", Value: result}}}
	if refused > 1 {
		ev.Notes = append(ev.Notes, audit.Note{Name: "refused", Value: strconv.Itoa(refused)})
	}
	ctx = context.WithoutCancel(ctx)
	err := a.st.WriteAudit(ctx, func(w *store.AuditWriter) error {
		_, err := a.log.Append(ctx, w, ev)
		return err
	})
	if err != nil {
		a.logger.Error("a refused credential of the metrics port has no audit log entry", "cause", "audit log")
	}
}
