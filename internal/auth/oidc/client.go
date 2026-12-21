// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// retryGap is the shortest time between two discoveries after a failed one, and between two fetches of the key set
// for an ID token whose key is not in the set. Anyone can start a login, so without it every start would send a
// request to a provider that is down; the gap bounds that to one request per gap.
const retryGap = 10 * time.Second

// ErrProviderDown is the refusal of a login while the provider does not answer, or answered with a document that
// failed its checks (docs/concepts/05-roles-and-auth.md, "Provider down: new OIDC login").
var ErrProviderDown = errors.New("oidc: the provider did not answer")

// HTTP sends the requests of a login. The caller passes the client of internal/upstream, which allows only https
// and the configured private host, follows no redirect, and limits time and size.
type HTTP interface {
	Getter
	Do(req *http.Request) (*http.Response, error)
}

// Options configures a Client.
type Options struct {
	Config Config
	// ClientSecret is oidc.client_secret; zero for a client without a secret, which PKCE then ties to the login.
	ClientSecret Secret
	// Discovery fetches the discovery document. It needs to reach only the origin of the issuer.
	Discovery Getter
	// Endpoints returns the client for the key set, token, and UserInfo endpoints of p. It is called once after the
	// discovery, because only the discovery document names the origins of these endpoints.
	Endpoints func(p *Provider) (HTTP, error)
	// Now is the clock.
	Now func() time.Time
}

// Client runs the authorization code flow of OpenID Connect Core 1.0, section 3.1, against one provider. It
// discovers the provider at the first login, not at start, so that mirror starts while the provider is down. It is
// safe for concurrent use.
type Client struct {
	opts Options

	mu       sync.Mutex
	conn     *connection
	failedAt time.Time
	keysAt   time.Time
}

// connection is a discovered provider with the client for its endpoints and the key set last fetched.
type connection struct {
	provider *Provider
	http     HTTP
	verifier *Verifier
}

// NewClient checks opts and returns a client. It sends no request.
func NewClient(opts Options) (*Client, error) {
	if err := opts.Config.validate(); err != nil {
		return nil, err
	}
	if opts.Discovery == nil || opts.Endpoints == nil || opts.Now == nil {
		return nil, errors.New("oidc: the client needs a discovery client, an endpoint client, and a clock")
	}
	return &Client{opts: opts}, nil
}

// Begin starts a login with the callback address redirectURI. It returns the state, nonce, and PKCE verifier,
// which the caller keeps on the server until the callback, and the address to send the browser to.
func (c *Client) Begin(ctx context.Context, redirectURI string) (Login, string, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return Login{}, "", err
	}
	l := NewLogin()
	u, err := AuthURL(conn.provider, c.opts.Config, redirectURI, l)
	if err != nil {
		return Login{}, "", err
	}
	return l, u, nil
}

// Finish checks the callback query of the login l, trades its code for the tokens, checks the ID token, and reads
// the groups from the UserInfo endpoint when the ID token has none. redirectURI is the one Begin was given. The
// caller removes l before it calls Finish, so that a callback is used once whatever the result.
func (c *Client) Finish(ctx context.Context, rawQuery string, l Login, redirectURI string) (*User, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	code, err := CheckCallback(conn.provider, rawQuery, l)
	if err != nil {
		return nil, err
	}
	tokens, err := c.exchange(ctx, conn, Exchange{RedirectURI: redirectURI, Code: code, Verifier: l.Verifier,
		ClientSecret: c.opts.ClientSecret})
	if err != nil {
		return nil, err
	}
	u, err := c.verify(ctx, conn, tokens, l.Nonce)
	if err != nil {
		return nil, err
	}
	if !u.HasGroups && conn.provider.userInfo != "" {
		if err := c.userInfo(ctx, conn, tokens.AccessToken, u); err != nil {
			return nil, err
		}
	}
	return u, nil
}

// connect returns the discovered provider, and discovers it when no discovery succeeded yet. A discovery that
// failed less than retryGap ago is not tried again.
func (c *Client) connect(ctx context.Context) (*connection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn, nil
	}
	now := c.opts.Now()
	if !c.failedAt.IsZero() && now.Sub(c.failedAt) < retryGap {
		return nil, ErrProviderDown
	}
	conn, err := c.discover(ctx)
	if err != nil {
		c.failedAt = now
		return nil, fmt.Errorf("%w: %w", ErrProviderDown, err)
	}
	c.conn, c.keysAt = conn, now
	return conn, nil
}

func (c *Client) discover(ctx context.Context) (*connection, error) {
	p, err := Discover(ctx, c.opts.Discovery, c.opts.Config)
	if err != nil {
		return nil, err
	}
	h, err := c.opts.Endpoints(p)
	if err != nil {
		return nil, fmt.Errorf("oidc: the client for the endpoints: %w", err)
	}
	keys, err := FetchKeySet(ctx, h, p)
	if err != nil {
		return nil, err
	}
	v, err := NewVerifier(c.opts.Config, p, keys, c.opts.Now)
	if err != nil {
		return nil, err
	}
	return &connection{provider: p, http: h, verifier: v}, nil
}

// exchange sends the token request (RFC 6749 section 4.1.3) and reads its answer.
func (c *Client) exchange(ctx context.Context, conn *connection, ex Exchange) (*TokenResponse, error) {
	req, err := NewTokenRequest(ctx, conn.provider, c.opts.Config, ex)
	if err != nil {
		return nil, err
	}
	resp, err := send(conn.http, req)
	if err != nil {
		return nil, fmt.Errorf("oidc: token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	return ReadTokenResponse(resp)
}

// verify checks the ID token. A token signed with a key that the set does not hold makes the client fetch the key
// set again once, because the provider may have rotated its keys (OpenID Connect Core 1.0, section 10.1.1); the
// fetch happens at most once per retryGap.
func (c *Client) verify(ctx context.Context, conn *connection, tokens *TokenResponse, nonce Secret) (*User, error) {
	u, err := c.verifier(conn).Verify(tokens.IDToken, nonce, tokens.AccessToken)
	if !errors.Is(err, ErrUnknownKey) {
		return u, err
	}
	v, ferr := c.refetchKeys(ctx, conn)
	if ferr != nil {
		return nil, errors.Join(err, ferr)
	}
	return v.Verify(tokens.IDToken, nonce, tokens.AccessToken)
}

func (c *Client) verifier(conn *connection) *Verifier {
	c.mu.Lock()
	defer c.mu.Unlock()
	return conn.verifier
}

// refetchKeys fetches the key set again and puts it in force, unless the last fetch is less than retryGap ago.
func (c *Client) refetchKeys(ctx context.Context, conn *connection) (*Verifier, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.opts.Now()
	if now.Sub(c.keysAt) < retryGap {
		return nil, errors.New("oidc: the key set was fetched less than 10 seconds ago")
	}
	c.keysAt = now
	keys, err := FetchKeySet(ctx, conn.http, conn.provider)
	if err != nil {
		return nil, err
	}
	v, err := NewVerifier(c.opts.Config, conn.provider, keys, c.opts.Now)
	if err != nil {
		return nil, err
	}
	conn.verifier = v
	return v, nil
}

// userInfo reads the groups of u from the UserInfo endpoint (OpenID Connect Core 1.0, section 5.3).
func (c *Client) userInfo(ctx context.Context, conn *connection, accessToken Secret, u *User) error {
	req, err := NewUserInfoRequest(ctx, conn.provider, accessToken)
	if err != nil {
		return err
	}
	resp, err := send(conn.http, req)
	if err != nil {
		return fmt.Errorf("oidc: UserInfo request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	return ReadUserInfo(resp, c.opts.Config, u)
}

// send sends req and refuses an answer that came from another address than req's: the client of
// internal/upstream follows no redirect, and this check holds even for a client that does.
func send(h HTTP, req *http.Request) (*http.Response, error) {
	resp, err := h.Do(req)
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		return nil, errors.New("the client returned no answer")
	}
	if err := sameAddress(req.URL.String(), resp); err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	return resp, nil
}

// sameAddress refuses a response whose request went to another address than u, which is the case after a
// redirect. A response that a test built by hand has no request and passes.
func sameAddress(u string, resp *http.Response) error {
	if resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.String() != u {
		return errors.New("the provider redirected the request to another address")
	}
	return nil
}
