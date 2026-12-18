// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// maxTokenResponseBytes bounds the answer of the token endpoint. No specification limits it; it holds an ID token
// and an access token of maxTokenBytes each, with room for the other members.
const maxTokenResponseBytes = 4 * maxTokenBytes

// Exchange is what the token request of one login needs.
type Exchange struct {
	// RedirectURI is the callback address sent in the authorization request.
	RedirectURI string
	// Code is the authorization code from CheckCallback.
	Code Secret
	// Verifier is the PKCE code_verifier of the login.
	Verifier Secret
	// ClientSecret is oidc.client_secret; zero for a client without a secret.
	ClientSecret Secret
}

// TokenResponse is the part of a successful token response that the login uses (Core 3.1.3.3). The refresh token is
// not kept: mirror does not use it, and a value that is not kept cannot leak.
type TokenResponse struct {
	IDToken     Secret
	AccessToken Secret
}

// NewTokenRequest builds the POST to the token endpoint (RFC 6749 section 4.1.3, RFC 7636 section 4.5). The caller
// sends it through the client of internal/upstream. With a client secret, the client authenticates with
// client_secret_basic, the default of Discovery 1.0 section 3; without one, the body names the client ID.
func NewTokenRequest(ctx context.Context, p *Provider, cfg Config, ex Exchange) (*http.Request, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := checkRedirectURI(ex.RedirectURI); err != nil {
		return nil, err
	}
	if ex.Code.IsZero() || ex.Verifier.IsZero() {
		return nil, errors.New("oidc: the token request needs the code and the verifier")
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {ex.Code.Reveal()},
		"redirect_uri":  {ex.RedirectURI},
		"code_verifier": {ex.Verifier.Reveal()},
	}
	if ex.ClientSecret.IsZero() {
		form.Set("client_id", cfg.ClientID)
	} else if !slices.Contains(p.authMethods, "client_secret_basic") {
		return nil, errors.New("oidc: the provider does not offer client_secret_basic for the client secret")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("oidc: the token request cannot be built")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if !ex.ClientSecret.IsZero() {
		req.Header.Set("Authorization", basicAuth(cfg.ClientID, ex.ClientSecret.Reveal()))
	}
	return req, nil
}

// basicAuth encodes client ID and secret with application/x-www-form-urlencoded before HTTP Basic, as RFC 6749
// section 2.3.1 asks; net/http's SetBasicAuth does not.
func basicAuth(id, secret string) string {
	pair := url.QueryEscape(id) + ":" + url.QueryEscape(secret)
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(pair))
}

// ReadTokenResponse reads the answer of the token endpoint. The caller closes the body.
func ReadTokenResponse(resp *http.Response) (*TokenResponse, error) {
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusBadRequest &&
		resp.StatusCode != http.StatusUnauthorized {
		return nil, fmt.Errorf("oidc: the token endpoint answered with status %d", resp.StatusCode)
	}
	body, err := readBody(resp, maxTokenResponseBytes, "application/json")
	if err != nil {
		return nil, fmt.Errorf("oidc: token response: %w", err)
	}
	tr, err := ParseTokenResponse(body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: the token endpoint answered with status %d", resp.StatusCode)
	}
	return tr, nil
}

// ParseTokenResponse parses a token response body. An error response (RFC 6749 section 5.2) returns its error code.
// A success needs a token_type of Bearer (Core 3.1.3.3, compared without case as RFC 6749 section 5.1 says), an
// access token, and an ID token.
func ParseTokenResponse(data []byte) (*TokenResponse, error) {
	if len(data) > maxTokenResponseBytes {
		return nil, fmt.Errorf("oidc: token response is larger than %d bytes", maxTokenResponseBytes)
	}
	obj, err := parseObject(data)
	if err != nil {
		return nil, fmt.Errorf("oidc: token response: %w", err)
	}
	if _, ok := obj["error"]; ok {
		code, _, _ := obj.str("error")
		return nil, providerError(code)
	}
	typ, err := obj.reqStr("token_type")
	if err != nil {
		return nil, fmt.Errorf("oidc: token response: %w", err)
	}
	if !strings.EqualFold(typ, "Bearer") {
		return nil, errors.New("oidc: token response: token_type is not Bearer")
	}
	access, err := obj.reqStr("access_token")
	if err != nil {
		return nil, fmt.Errorf("oidc: token response: %w", err)
	}
	if len(access) > maxTokenBytes || !isB64Token(access) {
		return nil, errors.New("oidc: token response: access_token is too long or not a bearer token")
	}
	id, err := obj.reqStr("id_token")
	if err != nil {
		return nil, fmt.Errorf("oidc: token response: %w", err)
	}
	return &TokenResponse{IDToken: NewSecret(id), AccessToken: NewSecret(access)}, nil
}

// isB64Token reports whether s has the b64token form of RFC 6750 section 2.1, so it can go into a header.
func isB64Token(s string) bool {
	body := strings.TrimRight(s, "=")
	if body == "" {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-._~+/", c) >= 0) {
			return false
		}
	}
	return true
}
