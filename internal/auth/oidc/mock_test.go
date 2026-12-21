// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// testClock is a clock that a test moves forward.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// grant is an authorization code the mock gave out, with what the token request must match.
type grant struct {
	nonce, challenge, redirect string
	used                       bool
}

// idToken is the ID token the mock is about to sign. A test changes it through mockProvider.token to answer wrongly.
type idToken struct {
	header map[string]any
	claims map[string]any
	key    crypto.Signer
	// sign replaces the signature step when set; the result is the whole token.
	sign func(input string) string
}

// mockProvider is an OpenID provider on the standard library: discovery, keys, authorization, token, and UserInfo
// endpoints. Its fields tell it to answer wrongly; each wrong answer has a test in flow_test.go.
type mockProvider struct {
	t      testing.TB
	srv    *httptest.Server
	other  *httptest.Server
	clock  *testClock
	issuer string

	mu     sync.Mutex
	key    crypto.Signer
	kid    string
	keys   []map[string]any
	codes  map[string]*grant
	secret string
	// groupsInToken puts the groups into the ID token; otherwise only the UserInfo endpoint has them.
	groupsInToken bool
	// discovery changes the discovery document.
	discovery func(map[string]any)
	// token changes the ID token before it is signed.
	token func(*idToken)
	// tokenBody replaces the body of the token response.
	tokenBody []byte
	// redirect sends the endpoint with this path to the other server instead of answering.
	redirect string
	// userInfoSub replaces the sub of the UserInfo answer.
	userInfoSub string
	// down makes the discovery endpoint answer 503; discoveries counts its requests.
	down        bool
	discoveries int
	// gate, when set, holds every discovery request until it is closed or the request is cancelled.
	gate chan struct{}
	// noKID leaves the kid out of the ID token header.
	noKID bool
}

func newMock(t testing.TB) *mockProvider {
	t.Helper()
	k := keysOnce()
	m := &mockProvider{t: t, clock: &testClock{now: testNow}, key: k.rsa, kid: "key-1", codes: map[string]*grant{},
		groupsInToken: true}
	m.keys = []map[string]any{rsaJWK(m.kid, &k.rsa.PublicKey)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", m.serveDiscovery)
	mux.HandleFunc("GET /keys", m.serveKeys)
	mux.HandleFunc("GET /authorize", m.serveAuthorize)
	mux.HandleFunc("POST /token", m.serveToken)
	mux.HandleFunc("GET /userinfo", m.serveUserInfo)
	m.srv = quietTLSServer(t, m.redirector(mux))
	m.other = quietTLSServer(t, mux)
	m.issuer = m.srv.URL + "/"
	return m
}

// quietTLSServer starts a TLS test server that does not log the handshakes that its Close cuts off.
func quietTLSServer(t testing.TB, h http.Handler) *httptest.Server {
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func (m *mockProvider) set(f func(m *mockProvider)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f(m)
}

// redirector sends the path named by m.redirect to the same path on the other server.
func (m *mockProvider) redirector(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		to := m.redirect
		m.mu.Unlock()
		if to != "" && r.URL.Path == to {
			http.Redirect(w, r, m.other.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (m *mockProvider) config() Config {
	return Config{Issuer: m.issuer, ClientID: testClientID, Scopes: []string{"openid"}, GroupsClaim: "groups"}
}

func (m *mockProvider) writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		m.t.Error(err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (m *mockProvider) serveDiscovery(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	gate := m.gate
	m.discoveries++
	m.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-r.Context().Done():
			return
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	base := m.srv.URL
	doc := map[string]any{
		"issuer":                                         m.issuer,
		"authorization_endpoint":                         base + "/authorize",
		"token_endpoint":                                 base + "/token",
		"jwks_uri":                                       base + "/keys",
		"userinfo_endpoint":                              base + "/userinfo",
		"response_types_supported":                       []string{"code"},
		"subject_types_supported":                        []string{"public"},
		"code_challenge_methods_supported":               []string{"S256"},
		"id_token_signing_alg_values_supported":          []string{"RS256", "ES256"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic"},
		"authorization_response_iss_parameter_supported": true,
	}
	if m.discovery != nil {
		m.discovery(doc)
	}
	m.writeJSON(w, http.StatusOK, doc)
}

func (m *mockProvider) serveKeys(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writeJSON(w, http.StatusOK, map[string]any{"keys": m.keys})
}

// serveAuthorize logs the user in at once and sends the browser back with a code, the state, and iss.
func (m *mockProvider) serveAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		q.Get("client_id") != testClientID || q.Get("code_challenge") == "" {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	code := rand.Text()
	m.mu.Lock()
	m.codes[code] = &grant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
	m.mu.Unlock()
	back := url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {m.issuer}}
	http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
}

// serveToken checks the token request as a provider must (RFC 6749 section 4.1.3, RFC 7636 section 4.6): a code
// is good once, and the verifier must hash to the challenge.
func (m *mockProvider) serveToken(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tokenBody != nil {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(m.tokenBody)
		return
	}
	if err := r.ParseForm(); err != nil {
		m.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	g := m.codes[r.PostForm.Get("code")]
	if g == nil || g.used || g.redirect != r.PostForm.Get("redirect_uri") ||
		challenge(r.PostForm.Get("code_verifier")) != g.challenge || !m.clientOK(r) {
		m.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	g.used = true
	access := rand.Text()
	m.writeJSON(w, http.StatusOK, map[string]string{"token_type": "Bearer", "access_token": access,
		"id_token": m.idToken(g.nonce)})
}

// clientOK checks client_secret_basic with a secret, and client_id in the body without one.
func (m *mockProvider) clientOK(r *http.Request) bool {
	id, secret, ok := r.BasicAuth()
	if m.secret == "" {
		return !ok && r.PostForm.Get("client_id") == testClientID
	}
	return ok && id == testClientID && secret == m.secret
}

func (m *mockProvider) idToken(nonce string) string {
	now := m.clock.Now()
	claims := map[string]any{"iss": m.issuer, "sub": "user-1", "aud": testClientID, "nonce": nonce,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "email": "user@example.com",
		"preferred_username": "olga"}
	if m.groupsInToken {
		claims["groups"] = []string{"engineering"}
	}
	tok := &idToken{header: map[string]any{"alg": "RS256", "kid": m.kid}, claims: claims, key: m.key}
	if m.noKID {
		delete(tok.header, "kid")
	}
	if m.token != nil {
		m.token(tok)
	}
	input := b64(mustJSON(m.t, tok.header)) + "." + b64(mustJSON(m.t, tok.claims))
	if tok.sign != nil {
		return tok.sign(input)
	}
	alg, _ := tok.header["alg"].(string)
	return input + "." + b64(signBytes(m.t, alg, tok.key, []byte(input)))
}

func (m *mockProvider) serveUserInfo(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	sub := "user-1"
	if m.userInfoSub != "" {
		sub = m.userInfoSub
	}
	m.writeJSON(w, http.StatusOK, map[string]any{"sub": sub, "groups": []string{"mirror-admins"}})
}

func (m *mockProvider) discoveryCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.discoveries
}

// rotate makes the provider sign with a new key and publish only that one.
func (m *mockProvider) rotate() {
	k := keysOnce()
	m.set(func(m *mockProvider) {
		m.key, m.kid = k.p256, "key-2"
		m.keys = []map[string]any{ecJWK(m.kid, &k.p256.PublicKey)}
		m.token = func(tok *idToken) { tok.header["alg"] = "ES256" }
	})
}

// hmacWithPublicKey signs with HS256 and the public key as the secret: the algorithm confusion of RFC 8725
// section 2.1.
func (m *mockProvider) hmacWithPublicKey(tok *idToken) {
	pub, err := x509.MarshalPKIXPublicKey(tok.key.Public())
	if err != nil {
		m.t.Fatal(err)
	}
	tok.header["alg"] = "HS256"
	tok.sign = func(input string) string {
		mac := hmac.New(sha256.New, pub)
		mac.Write([]byte(input))
		return input + "." + b64(mac.Sum(nil))
	}
}

// client returns a flow client against the mock. The HTTP client trusts the mock's certificate and follows
// redirects, as net/http does by default, so that the flow's own redirect check is what a test sees.
func (m *mockProvider) client(t testing.TB, secret string) *Client {
	t.Helper()
	// Both servers of httptest have the same certificate, so this client trusts the other server too.
	h := m.srv.Client()
	c, err := NewClient(Options{Config: m.config(), ClientSecret: NewSecret(secret), Discovery: getter{h},
		Endpoints: func(*Provider) (HTTP, error) { return getter{h}, nil }, Now: m.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// getter gives an http.Client the Get of the Getter interface with a context.
type getter struct{ c *http.Client }

func (g getter) Get(ctx context.Context, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	return g.c.Do(req)
}

func (g getter) Do(req *http.Request) (*http.Response, error) { return g.c.Do(req) }

// callback runs the browser part of a login: it opens the address from Begin at the mock and returns the query of
// the redirect back to the callback address.
func (m *mockProvider) callback(t testing.TB, authURL string) string {
	t.Helper()
	h := *m.srv.Client()
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := h.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("authorization answered %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	return loc.RawQuery
}

// oversized is a JSON document larger than every limit of the package.
func oversized() []byte {
	return fmt.Appendf(nil, `{"pad":"%s"}`, bytes.Repeat([]byte("a"), 4*maxTokenResponseBytes))
}
