// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// maxDiscoveryBytes bounds a discovery document. No specification limits it; 64 KiB is more than ten times the
// size of a document that lists every field of Discovery 1.0 section 3.
const maxDiscoveryBytes = 64 << 10

// Getter fetches a document. The caller passes the client of internal/upstream, which allows only https and the
// configured private host, and limits time and size; this package adds a size limit of its own for each document.
type Getter interface {
	Get(ctx context.Context, rawURL string) (*http.Response, error)
}

// Provider is a checked discovery document. Only ParseDiscovery and Discover make one.
type Provider struct {
	issuer        string
	authEndpoint  string
	tokenEndpoint string
	jwksURI       string
	userInfo      string
	issParameter  bool
	authMethods   []string
	algorithms    []string
}

// Issuer returns the issuer, equal to Config.Issuer.
func (p *Provider) Issuer() string { return p.issuer }

// AuthorizationEndpoint returns the address the browser is sent to.
func (p *Provider) AuthorizationEndpoint() string { return p.authEndpoint }

// TokenEndpoint returns the address where the code is traded for tokens.
func (p *Provider) TokenEndpoint() string { return p.tokenEndpoint }

// JWKSURI returns the address of the key set.
func (p *Provider) JWKSURI() string { return p.jwksURI }

// UserInfoEndpoint returns the address of the UserInfo endpoint, or "" when the provider has none.
func (p *Provider) UserInfoEndpoint() string { return p.userInfo }

// Algorithms returns the signature algorithms an ID token may use: the allow list of the config that the provider
// also offers.
func (p *Provider) Algorithms() []string { return slices.Clone(p.algorithms) }

// IssParameterSupported reports authorization_response_iss_parameter_supported (RFC 9207 section 3).
func (p *Provider) IssParameterSupported() bool { return p.issParameter }

// DiscoveryURL returns the address of the discovery document of issuer: the issuer without a trailing "/", then
// "/.well-known/openid-configuration" (Discovery 1.0 section 4).
func DiscoveryURL(issuer string) (string, error) {
	if err := checkIssuer(issuer); err != nil {
		return "", err
	}
	return strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration", nil
}

// Discover fetches and checks the discovery document of cfg.Issuer.
func Discover(ctx context.Context, g Getter, cfg Config) (*Provider, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	u, err := DiscoveryURL(cfg.Issuer)
	if err != nil {
		return nil, err
	}
	body, err := fetch(ctx, g, u, maxDiscoveryBytes, "application/json")
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery: %w", err)
	}
	return ParseDiscovery(body, cfg)
}

// FetchKeySet fetches and parses the key set of p. RFC 7517 section 8.5 registers application/jwk-set+json;
// application/json is accepted too.
func FetchKeySet(ctx context.Context, g Getter, p *Provider) (*KeySet, error) {
	body, err := fetch(ctx, g, p.jwksURI, maxKeySetBytes, "application/json", "application/jwk-set+json")
	if err != nil {
		return nil, fmt.Errorf("oidc: key set: %w", err)
	}
	return ParseKeySet(body)
}

// fetch gets a document of at most limit bytes with status 200 and one of the media types.
func fetch(ctx context.Context, g Getter, u string, limit int64, types ...string) ([]byte, error) {
	resp, err := g.Get(ctx, u)
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		return nil, errors.New("the client returned no answer")
	}
	defer func() { _ = resp.Body.Close() }()
	if err := sameAddress(u, resp); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the provider answered with status %d", resp.StatusCode)
	}
	return readBody(resp, limit, types...)
}

// readBody reads a response body of at most limit bytes after checking its media type.
func readBody(resp *http.Response, limit int64, types ...string) ([]byte, error) {
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || !slices.Contains(types, strings.ToLower(mt)) {
		return nil, fmt.Errorf("the content type is not %s", strings.Join(types, " or "))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("reading the answer: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("the answer is larger than %d bytes", limit)
	}
	return body, nil
}

// ParseDiscovery checks a discovery document (Discovery 1.0 sections 3 and 4.3) against cfg.
func ParseDiscovery(data []byte, cfg Config) (*Provider, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if len(data) > maxDiscoveryBytes {
		return nil, fmt.Errorf("oidc: discovery document is larger than %d bytes", maxDiscoveryBytes)
	}
	doc, err := parseObject(data)
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery document: %w", err)
	}
	p := &Provider{}
	if err := p.readEndpoints(doc, cfg.Issuer); err != nil {
		return nil, fmt.Errorf("oidc: discovery document: %w", err)
	}
	if err := p.readCapabilities(doc, cfg); err != nil {
		return nil, fmt.Errorf("oidc: discovery document: %w", err)
	}
	return p, nil
}

// readEndpoints reads the issuer and the addresses. Discovery 1.0 section 4.3: the issuer must be identical to the
// configured one, which stops a document of one provider from standing in for another.
func (p *Provider) readEndpoints(doc object, issuer string) error {
	got, err := doc.reqStr("issuer")
	if err != nil {
		return err
	}
	if got != issuer {
		return errors.New("issuer differs from the configured issuer")
	}
	p.issuer = got
	required := []struct {
		name string
		dst  *string
	}{
		{"authorization_endpoint", &p.authEndpoint},
		{"token_endpoint", &p.tokenEndpoint},
		{"jwks_uri", &p.jwksURI},
	}
	for _, r := range required {
		if *r.dst, err = endpoint(doc, r.name, true); err != nil {
			return err
		}
	}
	p.userInfo, err = endpoint(doc, "userinfo_endpoint", false)
	return err
}

// endpoint reads an https address without a fragment (RFC 6749 sections 3.1 and 3.2). A query is allowed there.
func endpoint(doc object, name string, required bool) (string, error) {
	s, ok, err := doc.str(name)
	if err != nil {
		return "", err
	}
	if !ok {
		if required {
			return "", fmt.Errorf("%s is missing", name)
		}
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" {
		return "", fmt.Errorf("%s is not an https address with a host", name)
	}
	if u.Fragment != "" || strings.ContainsAny(s, "# \t") || hasControl(s) {
		return "", fmt.Errorf("%s has a fragment or a space", name)
	}
	return s, nil
}

// readCapabilities checks that the provider offers the code flow with PKCE S256 and a signature algorithm of the
// allow list.
func (p *Provider) readCapabilities(doc object, cfg Config) error {
	if err := needs(doc, "response_types_supported", "code", true); err != nil {
		return err
	}
	// RFC 8414 section 2: a provider that leaves the list out does not support PKCE, and mirror sends every login
	// with an S256 challenge (RFC 7636 section 4.2).
	if _, ok := doc["code_challenge_methods_supported"]; !ok {
		return errors.New("code_challenge_methods_supported is missing; mirror needs a provider that offers PKCE with S256")
	}
	if err := needs(doc, "code_challenge_methods_supported", "S256", true); err != nil {
		return err
	}
	// Discovery 1.0 section 3: a missing list means "authorization_code" and "implicit".
	if err := needs(doc, "grant_types_supported", "authorization_code", false); err != nil {
		return err
	}
	offered, ok, err := doc.strList("id_token_signing_alg_values_supported")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("id_token_signing_alg_values_supported is missing")
	}
	for _, a := range cfg.algorithms() {
		if slices.Contains(offered, a) {
			p.algorithms = append(p.algorithms, a)
		}
	}
	if len(p.algorithms) == 0 {
		return fmt.Errorf("the provider signs ID tokens with none of %s", strings.Join(cfg.algorithms(), ", "))
	}
	if p.issParameter, err = doc.boolean("authorization_response_iss_parameter_supported"); err != nil {
		return err
	}
	methods, ok, err := doc.strList("token_endpoint_auth_methods_supported")
	if err != nil {
		return err
	}
	if !ok {
		methods = []string{"client_secret_basic"}
	}
	p.authMethods = methods
	return nil
}

// needs checks that the list name contains value. An optional list that is missing passes.
func needs(doc object, name, value string, required bool) error {
	list, ok, err := doc.strList(name)
	if err != nil {
		return err
	}
	if !ok {
		if required {
			return fmt.Errorf("%s is missing", name)
		}
		return nil
	}
	if !slices.Contains(list, value) {
		return fmt.Errorf("%s does not contain %s", name, value)
	}
	return nil
}
