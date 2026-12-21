// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"
	"errors"
	"fmt"
	"time"
)

const (
	// retryGap is the shortest time between two discoveries after a failed one, and between two fetches of the key
	// set for an ID token whose key is not in the set. Anyone can start a login, so without it every start would send
	// a request to a provider that is down; the gap bounds that to one request per gap.
	retryGap = 10 * time.Second
	// maxConnectionAge is how long a discovery and its key set are used before the next login fetches both again.
	// No specification sets it; a key that the provider withdrew while its kid is still in our set, for example
	// after a leak, then checks ID tokens for at most one day, and changed endpoints take effect within a day.
	maxConnectionAge = 24 * time.Hour
	// fetchTimeout bounds a discovery with its key set, or a refetch of the key set. A fetch runs on its own
	// context, so a caller that goes away neither stops it nor makes it count as a failure of the provider.
	fetchTimeout = time.Minute
)

// connect returns the discovered provider. Without one, or with one older than maxConnectionAge, it starts a
// discovery unless one is in flight or one failed less than retryGap ago, and waits for it. The discovery runs
// outside the lock: no caller waits for the lock during a request to the provider.
func (c *Client) connect(ctx context.Context) (*connection, error) {
	for {
		conn, wait, err := c.connectState(ctx)
		if conn != nil || err != nil {
			return conn, err
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// connectState returns the provider, the channel to wait on, or the error of the last discovery.
func (c *Client) connectState(ctx context.Context) (*connection, chan struct{}, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.opts.Now()
	switch {
	case c.conn != nil && now.Sub(c.fetchedAt) < maxConnectionAge:
		return c.conn, nil, nil
	case c.discovering != nil:
		return nil, c.discovering, nil
	case !c.failedAt.IsZero() && now.Sub(c.failedAt) < retryGap:
		return nil, nil, fmt.Errorf("%w: %w", ErrProviderDown, c.failure)
	}
	wait := make(chan struct{})
	c.discovering = wait
	go c.discoverOnce(context.WithoutCancel(ctx), wait)
	return nil, wait, nil
}

// discoverOnce runs one discovery and records its result. A failed discovery drops the provider found before: a
// provider that cannot be discovered again is not trusted for another day.
func (c *Client) discoverOnce(parent context.Context, done chan struct{}) {
	ctx, cancel := context.WithTimeout(parent, fetchTimeout)
	defer cancel()
	conn, err := c.discover(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.opts.Now()
	if err != nil {
		c.conn, c.failedAt, c.failure = nil, now, err
	} else {
		c.conn, c.fetchedAt, c.keysAt, c.failedAt, c.failure = conn, now, now, time.Time{}, nil
	}
	c.discovering = nil
	close(done)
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

// verify checks the ID token. A token whose key the set does not hold, or a token without kid whose signature
// fails against the one key of the set, makes the client fetch the key set again once, because the provider may
// have rotated its keys (OpenID Connect Core 1.0, section 10.1.1; RFC 7517 section 4.5 on kid).
func (c *Client) verify(ctx context.Context, conn *connection, tokens *TokenResponse, nonce Secret) (*User, error) {
	u, err := c.verifier(conn).Verify(tokens.IDToken, nonce, tokens.AccessToken)
	if !errors.Is(err, ErrUnknownKey) && !errors.Is(err, errOnlyKeyFailed) {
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

// refetchKeys fetches the key set of conn again, or waits for the fetch in flight, and returns the verifier then in
// force. A fetch less than retryGap after the last one is refused. The fetch runs outside the lock.
func (c *Client) refetchKeys(ctx context.Context, conn *connection) (*Verifier, error) {
	c.mu.Lock()
	wait := c.refetching
	if wait == nil {
		now := c.opts.Now()
		if now.Sub(c.keysAt) < retryGap {
			c.mu.Unlock()
			return nil, errors.New("oidc: the key set was fetched less than 10 seconds ago")
		}
		wait = make(chan struct{})
		c.refetching, c.keysAt = wait, now
		go c.refetchOnce(context.WithoutCancel(ctx), conn, wait)
	}
	c.mu.Unlock()
	select {
	case <-wait:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return conn.verifier, c.keysErr
}

func (c *Client) refetchOnce(parent context.Context, conn *connection, done chan struct{}) {
	ctx, cancel := context.WithTimeout(parent, fetchTimeout)
	defer cancel()
	v, err := c.fetchVerifier(ctx, conn)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keysErr = err
	if err == nil {
		conn.verifier = v
	}
	c.refetching = nil
	close(done)
}

func (c *Client) fetchVerifier(ctx context.Context, conn *connection) (*Verifier, error) {
	keys, err := FetchKeySet(ctx, conn.http, conn.provider)
	if err != nil {
		return nil, err
	}
	return NewVerifier(c.opts.Config, conn.provider, keys, c.opts.Now)
}
