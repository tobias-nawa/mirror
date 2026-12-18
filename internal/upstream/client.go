// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package upstream is the one HTTP client through which mirror reaches every upstream, the malware feed, and the
// OIDC provider. It reaches only the targets it was built with, checks every address it connects to, follows
// redirects only between those targets, and limits the size and the time of every response.
package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// maxRedirectsCap is the most redirects a client may follow. It is the limit net/http uses by default
// (https://pkg.go.dev/net/http#Client).
const maxRedirectsCap = 10

// maxHeaderBytes bounds the response header. It is the value of http.DefaultMaxHeaderBytes, written out so that a
// change of the default in Go does not widen it.
const maxHeaderBytes = 1 << 20

// idleConnTimeout is how long an unused connection stays open, the value of http.DefaultTransport.
const idleConnTimeout = 90 * time.Second

// Options configures a client. Every limit must be set: no value turns a limit off.
type Options struct {
	// Targets are the origins the client may reach. A request or a redirect to any other origin is refused.
	Targets []Target
	// MaxBytes is the largest response body, in bytes.
	MaxBytes int64
	// DialTimeout bounds the DNS lookup and the TCP connect of one connection.
	DialTimeout time.Duration
	// TLSHandshakeTimeout bounds the TLS handshake of one connection.
	TLSHandshakeTimeout time.Duration
	// ResponseHeaderTimeout bounds the wait for the response header after the request was written.
	ResponseHeaderTimeout time.Duration
	// RequestTimeout bounds a whole request: connections, redirects, and reading the body.
	RequestTimeout time.Duration
	// MaxRedirects is the most redirects one request follows, from 0 to 10.
	MaxRedirects int
}

// Client is the upstream HTTP client. It is safe for concurrent use.
type Client struct {
	http         *http.Client
	transport    *http.Transport
	targets      map[origin]*target
	dialer       *dialer
	maxBytes     int64
	maxRedirects int
	tlsTimeout   time.Duration
}

// hooks replace the address check and the DNS resolver. Only tests of this package set them, through newClient:
// they are unexported, so neither the config nor another package can reach them. Tests need them because their
// servers listen on loopback, which the real check refuses.
type hooks struct {
	classify func(netip.Addr) (addrClass, string)
	resolver resolver
}

// New returns a client that reaches only the targets in opts.
func New(opts Options) (*Client, error) {
	return newClient(opts, hooks{})
}

func newClient(opts Options, h hooks) (*Client, error) {
	if err := checkLimits(opts); err != nil {
		return nil, err
	}
	targets, err := buildTargets(opts.Targets)
	if err != nil {
		return nil, err
	}
	if h.classify == nil {
		h.classify = classify
	}
	if h.resolver == nil {
		h.resolver = &net.Resolver{}
	}
	c := &Client{
		targets:      targets,
		dialer:       &dialer{resolver: h.resolver, classify: h.classify, timeout: opts.DialTimeout},
		maxBytes:     opts.MaxBytes,
		maxRedirects: opts.MaxRedirects,
		tlsTimeout:   opts.TLSHandshakeTimeout,
	}
	c.transport = c.newTransport(opts.ResponseHeaderTimeout)
	c.http = &http.Client{
		Transport:     guard{c: c, next: c.transport},
		CheckRedirect: c.checkRedirect,
		Timeout:       opts.RequestTimeout,
		// No cookie jar: a cookie from one upstream is never sent anywhere.
		Jar: nil,
	}
	return c, nil
}

func checkLimits(opts Options) error {
	switch {
	case opts.MaxBytes <= 0:
		return errors.New("upstream client: the size limit must be larger than 0")
	case opts.DialTimeout <= 0, opts.TLSHandshakeTimeout <= 0, opts.ResponseHeaderTimeout <= 0, opts.RequestTimeout <= 0:
		return errors.New("upstream client: every time limit must be larger than 0")
	case opts.MaxRedirects < 0 || opts.MaxRedirects > maxRedirectsCap:
		return fmt.Errorf("upstream client: the redirect limit must be 0 to %d", maxRedirectsCap)
	}
	return nil
}

func buildTargets(list []Target) (map[origin]*target, error) {
	if len(list) == 0 {
		return nil, errors.New("upstream client: no target: name at least one origin it may reach")
	}
	targets := make(map[origin]*target, len(list))
	for _, t := range list {
		tt, err := newTarget(t)
		if err != nil {
			return nil, fmt.Errorf("upstream client: %w", err)
		}
		if _, dup := targets[tt.origin]; dup {
			return nil, fmt.Errorf("upstream client: target %s is named twice", tt.origin)
		}
		targets[tt.origin] = tt
	}
	return targets, nil
}

func (c *Client) newTransport(headerTimeout time.Duration) *http.Transport {
	// HTTP/1.1 only: the TLS connection is made in dialTLS, and HTTP/2 would need its own review of limits.
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	return &http.Transport{
		// No proxy, and none from the environment (HTTPS_PROXY): a proxy would make the connection, so the address
		// check would see the proxy and not the upstream. A proxy needs a decision first.
		Proxy:          nil,
		DialContext:    c.dialPlain,
		DialTLSContext: c.dialTLS,
		// net/http decodes gzip by itself when it asked for gzip. Every decompression of upstream data runs in
		// internal/archive under its limits (docs/concepts/06-architecture.md).
		DisableCompression:     true,
		ResponseHeaderTimeout:  headerTimeout,
		MaxResponseHeaderBytes: maxHeaderBytes,
		IdleConnTimeout:        idleConnTimeout,
		Protocols:              &protocols,
	}
}

// Do sends req and returns the response with a body that stops at the size limit with a *TooLargeError.
// A refused request returns an error that wraps a *RefusedError.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.ContentLength > c.maxBytes {
		_ = resp.Body.Close()
		return nil, &TooLargeError{Limit: c.maxBytes}
	}
	resp.Body = newLimitedBody(resp.Body, c.maxBytes)
	return resp, nil
}

// Get sends a GET request for rawURL.
func (c *Client) Get(ctx context.Context, rawURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

// CloseIdleConnections closes the connections that are open and unused.
func (c *Client) CloseIdleConnections() {
	c.transport.CloseIdleConnections()
}

func (c *Client) dialPlain(ctx context.Context, _, addr string) (net.Conn, error) {
	t, err := c.targetForAddr("http", addr)
	if err != nil {
		return nil, err
	}
	return c.dialer.dial(ctx, t.host, t.port, t.reach)
}

func (c *Client) dialTLS(ctx context.Context, _, addr string) (net.Conn, error) {
	t, err := c.targetForAddr("https", addr)
	if err != nil {
		return nil, err
	}
	conn, err := c.dialer.dial(ctx, t.host, t.port, t.reach)
	if err != nil {
		return nil, err
	}
	return handshake(ctx, conn, t.tls, c.tlsTimeout)
}

// targetForAddr finds the target again at dial time, so that no connection is made for an origin without one.
func (c *Client) targetForAddr(scheme, addr string) (*target, error) {
	o, err := originOfAddr(scheme, addr)
	if err != nil {
		return nil, refused("cannot read the address %q: %v", addr, err)
	}
	t, ok := c.targets[o]
	if !ok {
		return nil, refused("%s is not a target of this client", o)
	}
	return t, nil
}

// guard checks every request, the first one and each redirect, and attaches the credential of its target.
type guard struct {
	c    *Client
	next http.RoundTripper
}

func (g guard) RoundTrip(req *http.Request) (*http.Response, error) {
	t, err := g.c.check(req)
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if !t.credential.IsZero() {
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", t.credential.header)
	}
	return g.next.RoundTrip(req)
}

func (c *Client) check(req *http.Request) (*target, error) {
	u := req.URL
	if u.User != nil {
		return nil, refused("the URL holds user info; credentials are set per target only")
	}
	o, err := originOf(u)
	if err != nil {
		return nil, refused("the URL has no valid host and port: %v", err)
	}
	t, ok := c.targets[o]
	if !ok {
		return nil, refused("%s is not a target of this client", o)
	}
	if req.Host != "" && req.Host != u.Host {
		return nil, refused("the Host header %q differs from the URL host", req.Host)
	}
	return t, nil
}

// checkRedirect is called by net/http before each redirect, after it copied the headers of the first request.
// The target of the redirect is checked in guard.RoundTrip like any request.
func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > c.maxRedirects {
		return refused("more than %d redirects", c.maxRedirects)
	}
	for _, v := range via {
		if v.URL.Scheme == "https" && req.URL.Scheme != "https" {
			return refused("redirect from https to %s", req.URL.Scheme)
		}
	}
	first, err1 := originOf(via[0].URL)
	next, err2 := originOf(req.URL)
	if err1 != nil || err2 != nil || first != next {
		// net/http keeps these headers for a subdomain or another port. A credential belongs to one origin.
		for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
			req.Header.Del(h)
		}
	}
	return nil
}
