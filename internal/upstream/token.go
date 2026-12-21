// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Limits of the token flow. The answer of a token server is hostile: a Docker Hub token is a JWT of about 1.5 KiB,
// and its answer is below 4 KiB. Starting values.
const (
	maxTokenAnswer = 64 << 10
	maxTokenLen    = 16 << 10
	maxTokenParam  = 1024
	// maxTokens bounds the tokens kept in memory: one per repository of an upstream.
	maxTokens = 1024
	// defaultTokenLife is the lifetime of a token whose answer has no expires_in, as the token specification sets
	// it; maxTokenLife caps a longer one, so a token stays in memory no longer than an hour.
	defaultTokenLife = 60 * time.Second
	maxTokenLife     = time.Hour
	// tokenMargin ends the use of a token before it expires, so no request is sent with one that ends on the way.
	tokenMargin = 10 * time.Second
)

// ErrTokenServer means a Bearer challenge of an upstream named a token server that the client may not ask, or the
// token server did not give a token. The request fails closed: no credential goes to a host nobody allowed.
var ErrTokenServer = errors.New("the token server of the upstream is not allowed or gave no token")

// bearerKey is the context key of the Bearer token of one request, which guard sends in place of the credential of
// the target, to its origin only.
type bearerKey struct{}

// noCredentialKey is the context key that marks a token request: guard sends it, and every redirect of it, without
// the credential of any target. A token server is input of the upstream, so it gets a credential only when the
// config names one for it explicitly (docs/concepts/14-oci-images.md), which no setting does yet.
type noCredentialKey struct{}

// bearerFor is a Bearer token for one origin.
type bearerFor struct {
	origin origin
	cred   Credential
}

// tokenCache keeps the tokens of the token flow until they expire, by origin and repository. It is safe for
// concurrent use.
type tokenCache struct {
	mu      sync.Mutex
	entries map[string]tokenEntry
	now     func() time.Time
}

type tokenEntry struct {
	cred  Credential
	until time.Time
}

func (c *tokenCache) get(key string) (Credential, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || !c.now().Before(e.until) {
		delete(c.entries, key)
		return Credential{}, false
	}
	return e.cred, true
}

// put keeps cred for key until until. When the cache is full, the expired entries go first, then the one that
// expires soonest.
func (c *tokenCache) put(key string, cred Credential, until time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[key]; !ok && len(c.entries) >= maxTokens {
		now, first := c.now(), ""
		for k, e := range c.entries {
			if !now.Before(e.until) {
				delete(c.entries, k)
			} else if first == "" || e.until.Before(c.entries[first].until) {
				first = k
			}
		}
		if len(c.entries) >= maxTokens {
			delete(c.entries, first)
		}
	}
	c.entries[key] = tokenEntry{cred: cred, until: until}
}

func (c *tokenCache) drop(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, key)
}

// doToken sends a GET or HEAD request of a client with token servers. A token kept for the repository goes with
// the first try. A 401 with a Bearer challenge gets a token from the token server and one more try; a second 401
// is the answer. The token goes only to the origin of the request, never with a redirect to another one.
func (c *Client) doToken(req *http.Request) (*http.Response, error) {
	o, err := originOf(req.URL)
	if err != nil {
		return c.do(req, req)
	}
	repo := repositoryOf(req.URL.Path)
	key := o.String()
	if repo != "" {
		key += "\x00" + repo
	}
	if cred, ok := c.tokens.get(key); ok {
		resp, err := c.do(withBearer(req, o, cred), req)
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			return resp, err
		}
		_ = resp.Body.Close()
		c.tokens.drop(key)
	}
	resp, err := c.do(req, req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	ch, ok := findBearer(resp.Header.Values("WWW-Authenticate"))
	if !ok {
		return resp, nil
	}
	_ = resp.Body.Close()
	cred, until, err := c.fetchToken(req.Context(), ch, repo)
	if err != nil {
		return nil, err
	}
	c.tokens.put(key, cred, until)
	return c.do(withBearer(req, o, cred), req)
}

// withBearer returns a copy of req whose context carries cred for the origin o.
func withBearer(req *http.Request, o origin, cred Credential) *http.Request {
	return req.Clone(context.WithValue(req.Context(), bearerKey{}, bearerFor{origin: o, cred: cred}))
}

// repositoryOf returns the repository of an OCI path, the part between /v2/ and the last /manifests/, /blobs/,
// /tags/, or /referrers/ (OCI distribution specification), or "" for a path of another form. A token covers one
// repository, so the cache keeps it by origin and repository, and the challenge may ask only for its pull scope.
func repositoryOf(path string) string {
	_, rest, ok := strings.Cut(path, "/v2/")
	if !ok {
		return ""
	}
	end := -1
	for _, word := range []string{"/manifests/", "/blobs/", "/tags/", "/referrers/"} {
		end = max(end, strings.LastIndex(rest, word))
	}
	if end <= 0 {
		return ""
	}
	return rest[:end]
}

// fetchToken asks the token server of ch for a pull token of repo (token authentication of the distribution
// specification). The realm must be an https URL on a host of TokenServers that is a target of the client. The
// token request carries no credential, also when the token server is the host of the upstream. It returns the
// token and the time its use ends.
func (c *Client) fetchToken(ctx context.Context, ch bearerChallenge, repo string) (Credential, time.Time, error) {
	u, err := c.realmURL(ch, repo)
	if err != nil {
		return Credential{}, time.Time{}, err
	}
	ctx = context.WithValue(ctx, noCredentialKey{}, true)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Credential{}, time.Time{}, tokenRefused("the realm is not a URL")
	}
	req.Header.Set("Accept", "application/json")
	start := c.tokens.now()
	resp, err := c.do(req, req)
	if err != nil {
		return Credential{}, time.Time{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Credential{}, time.Time{}, tokenRefused("the token server answered with status %d", resp.StatusCode)
	}
	var doc struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTokenAnswer)).Decode(&doc); err != nil {
		return Credential{}, time.Time{}, tokenRefused("the token server answered with no JSON object")
	}
	tok := doc.Token
	if tok == "" {
		tok = doc.AccessToken
	}
	cred, err := BearerCredential(tok)
	if err != nil || len(tok) > maxTokenLen {
		return Credential{}, time.Time{}, tokenRefused("the token server answered with no valid token")
	}
	return cred, start.Add(tokenLife(doc.ExpiresIn) - tokenMargin), nil
}

// tokenLife is the lifetime of a token whose answer states expires_in seconds: 60 seconds when it states none or
// a value below that, as the token specification says, and at most maxTokenLife.
func tokenLife(expiresIn int64) time.Duration {
	if expiresIn < int64(defaultTokenLife/time.Second) {
		return defaultTokenLife
	}
	if expiresIn > int64(maxTokenLife/time.Second) {
		return maxTokenLife
	}
	return time.Duration(expiresIn) * time.Second
}

// realmURL checks the realm and the scope of ch and returns the URL of the token request, with service and scope in
// the query. The scope must be the pull of repo, the repository of the request, and nothing else: a challenge that
// asks for push, for another repository, or for several scopes is not one mirror answers. A request outside a
// repository gets no token. A scope or service in the query of the realm is dropped.
func (c *Client) realmURL(ch bearerChallenge, repo string) (*url.URL, error) {
	if repo == "" {
		// A token covers the pull of one repository; mirror needs no token for any other request.
		return nil, tokenRefused("the request names no repository, so mirror asks for no token")
	}
	if ch.scope != "repository:"+repo+":pull" {
		return nil, tokenRefused("the challenge asks for a scope other than the pull of the requested repository")
	}
	u, err := url.Parse(ch.realm)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return nil, tokenRefused("the realm is not an https URL")
	}
	o, err := originOf(u)
	if err != nil {
		return nil, tokenRefused("the realm has no valid host")
	}
	if _, target := c.targets[o]; !target || !c.tokenServers[o.host] {
		// The host passed canonicalHost in originOf, so it holds only the bytes of a host name or an address.
		return nil, tokenRefused("the token server %s is not allowed for this upstream", o.host)
	}
	q := u.Query()
	// The realm is input of the upstream: a scope or service in its query must not widen the request.
	q.Del("scope")
	q.Del("service")
	for _, p := range []struct{ name, value string }{{"service", ch.service}, {"scope", ch.scope}} {
		if p.value == "" {
			continue
		}
		if !tokenParam(p.value) {
			return nil, tokenRefused("the challenge has a %s that is not printable ASCII", p.name)
		}
		q.Set(p.name, p.value)
	}
	u.RawQuery = q.Encode()
	return u, nil
}

// tokenParam reports whether v may go to the token server as a query parameter: printable ASCII, at most
// maxTokenParam bytes.
func tokenParam(v string) bool {
	return len(v) <= maxTokenParam && !strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r > '~' })
}

func tokenRefused(format string, args ...any) error {
	e := refused(format, args...).(*RefusedError)
	e.cause = ErrTokenServer
	return e
}
