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
	"slices"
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
	// TokenServers are the hosts that may answer a Bearer challenge of an upstream with a token (token.go). Each
	// one is the host of an https target. The token request carries no credential of any target, also when the
	// token server is the host of the upstream. Empty: a Bearer challenge is the answer as it is.
	TokenServers []string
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
	tokenServers map[string]bool
	tokens       *tokenCache
}

// hooks replace the address check and the DNS resolver. Only tests of this package set them, through newClient:
// they are unexported, so neither the config nor another package can reach them. Tests need them because their
// servers listen on loopback, which the real check refuses.
type hooks struct {
	classify func(netip.Addr) (addrClass, string)
	resolver resolver
	now      func() time.Time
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
	servers, err := tokenServers(opts.TokenServers, targets)
	if err != nil {
		return nil, err
	}
	if h.now == nil {
		h.now = time.Now
	}
	c := &Client{
		targets:      targets,
		dialer:       &dialer{resolver: h.resolver, classify: h.classify, timeout: opts.DialTimeout},
		maxBytes:     opts.MaxBytes,
		maxRedirects: opts.MaxRedirects,
		tlsTimeout:   opts.TLSHandshakeTimeout,
		tokenServers: servers,
		tokens:       &tokenCache{entries: map[string]tokenEntry{}, now: h.now},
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

// tokenServers checks that each token server is the host of an https target.
func tokenServers(hosts []string, targets map[origin]*target) (map[string]bool, error) {
	out := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		found := false
		for o := range targets {
			found = found || o.scheme == "https" && o.host == h
		}
		if !found {
			return nil, fmt.Errorf("upstream client: token server %q is not the host of an https target", h)
		}
		out[h] = true
	}
	return out, nil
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

// Do sends req and returns the response with a body that stops at the size limit with a *TooLargeError. A read of
// the body after the whole-request limit, or after the context of req ended, fails with an error that wraps
// context.DeadlineExceeded or the error of the context. A refused request returns an error that wraps a
// *RefusedError.
//
// With token servers, a GET or HEAD request that the upstream answers with a Bearer challenge gets a token and one
// more try (token.go). A token server that is not allowed fails with an error that wraps ErrTokenServer.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if len(c.tokenServers) > 0 && (req.Method == http.MethodGet || req.Method == http.MethodHead) {
		return c.doToken(req)
	}
	return c.do(req, req)
}

// do sends sent, which is req or a copy of it with a token in its context, and points the response at req.
func (c *Client) do(sent, req *http.Request) (*http.Response, error) {
	// The whole-request limit of the body starts before the one of net/http, so it never ends later.
	end := time.Now().Add(c.http.Timeout)
	resp, err := c.http.Do(sent)
	if err != nil {
		return nil, err
	}
	if endUnknown(req, resp) {
		_ = resp.Body.Close()
		return nil, &RefusedError{Reason: ErrUnknownLength.Error(), cause: ErrUnknownLength}
	}
	if resp.ContentLength > c.maxBytes {
		_ = resp.Body.Close()
		return nil, &TooLargeError{Limit: c.maxBytes}
	}
	resp.Body = newLimitedBody(req.Context(), resp.Body, c.maxBytes, end)
	// The first request of the chain is a copy that net/http made with the deadline of the client. Point at the
	// caller's own request in its place. guard already replaced every request that held a credential.
	first := resp
	for first.Request != nil && first.Request.Response != nil {
		first = first.Request.Response
	}
	first.Request = req
	return resp, nil
}

// endUnknown reports whether resp is a success whose body ends only where the connection closes: no Content-Length
// and no chunked transfer coding (https://www.rfc-editor.org/rfc/rfc9112#section-6.3, rule 8). crypto/tls reads a
// connection that closes without close_notify at a record boundary as a clean end (readRecordOrCCS in
// https://go.dev/src/crypto/tls/conn.go), so a cut body would look complete. net/http gives such a body the length
// -1 and a response without a body the length 0, except that a response to HEAD keeps the length of its header.
func endUnknown(req *http.Request, resp *http.Response) bool {
	success := resp.StatusCode >= 200 && resp.StatusCode <= 299
	return success && req.Method != http.MethodHead && resp.ContentLength < 0 &&
		!slices.Contains(resp.TransferEncoding, "chunked")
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
	cred := t.credential
	if req.Context().Value(noCredentialKey{}) != nil {
		cred = Credential{}
	}
	if b, ok := req.Context().Value(bearerKey{}).(bearerFor); ok && b.origin == t.origin {
		// The token of the token flow goes to the origin it was asked for, in place of the credential of the
		// target; a redirect to another origin gets that origin's credential, if any.
		cred = b.cred
	}
	if cred.IsZero() {
		return g.next.RoundTrip(req)
	}
	sent := req.Clone(req.Context())
	sent.Header.Set("Authorization", cred.header)
	resp, err := g.next.RoundTrip(sent)
	if resp != nil {
		// The transport points resp.Request at the request it sent, which holds the credential. A caller that
		// logs the response or walks resp.Request.Response gets the request without it.
		resp.Request = req
	}
	return resp, err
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
		// Only a configured target may be the target of a redirect, so a redirect to a CDN host that is not a
		// target fails closed. Whether an adapter may name further hosts, or any public host over HTTPS, is decided
		// with the adapters; this lookup is where such a rule would go.
		return nil, refused("%s is not a target of this client", o)
	}
	if req.Host != "" && req.Host != u.Host {
		return nil, refused("the Host header %q differs from the URL host", req.Host)
	}
	return t, nil
}

// redirectHeaders are the request headers kept on a redirect to another origin. They select the content and
// carry no secret: Accept picks the media type (OCI manifests), Range resumes a download, If-None-Match and
// If-Modified-Since revalidate a cached copy, and User-Agent names mirror. Every other header may hold a key that
// belongs to the first origin (X-Api-Key, Cookie, Authorization), so it is dropped.
var redirectHeaders = []string{"Accept", "User-Agent", "Range", "If-None-Match", "If-Modified-Since"}

// checkRedirect is called by net/http before each redirect, after it copied the headers of the first request and
// set Referer. The target of the redirect is checked in guard.RoundTrip like any request.
func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > c.maxRedirects {
		return refused("more than %d redirects", c.maxRedirects)
	}
	for _, v := range via {
		if v.URL.Scheme == "https" && req.URL.Scheme != "https" {
			return refused("redirect from https to %s", req.URL.Scheme)
		}
	}
	// The Referer holds the previous URL with its query string, which can carry a token.
	req.Header.Del("Referer")
	first, err1 := originOf(via[0].URL)
	next, err2 := originOf(req.URL)
	if err1 == nil && err2 == nil && first == next {
		return nil
	}
	// A 307 or 308 resends the method and the body, and a body can hold a secret (an OIDC client_secret_post).
	hasBody := req.Body != nil && req.Body != http.NoBody
	if hasBody || (req.Method != http.MethodGet && req.Method != http.MethodHead) {
		return refused("%s redirect with a body to another origin", req.Method)
	}
	kept := make(http.Header, len(redirectHeaders))
	for _, h := range redirectHeaders {
		if v := req.Header.Values(h); len(v) > 0 {
			kept[h] = v
		}
	}
	req.Header = kept
	return nil
}
