// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	// randomBytes is the size of state, nonce, and the PKCE verifier: RFC 7636 section 4.1 recommends a 32-octet
	// random value, base64url-encoded to 43 characters.
	randomBytes = 32
	// maxCodeBytes bounds the authorization code. RFC 6749 sets no length; the bound keeps a hostile callback from
	// growing the token request.
	maxCodeBytes = 4096
	// maxErrorBytes bounds the error code of a refused login that is put into an error message.
	maxErrorBytes = 64
)

// Login is what one login keeps on the server between the redirect to the provider and the callback.
type Login struct {
	// State ties the callback to this browser (RFC 6749 section 10.12).
	State Secret
	// Nonce ties the ID token to this login (Core 3.1.2.1).
	Nonce Secret
	// Verifier is the PKCE code_verifier (RFC 7636 section 4.1).
	Verifier Secret
}

// NewLogin makes a state, a nonce, and a PKCE verifier of 32 random bytes each from crypto/rand.
func NewLogin() Login {
	return Login{State: randomSecret(), Nonce: randomSecret(), Verifier: randomSecret()}
}

func randomSecret() Secret {
	b := make([]byte, randomBytes)
	// crypto/rand.Read never returns an error; it ends the program when the system has no random source.
	_, _ = rand.Read(b)
	return NewSecret(b64URL.EncodeToString(b))
}

// challenge returns the S256 code_challenge: BASE64URL(SHA256(ASCII(code_verifier))) (RFC 7636 section 4.2).
func challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return b64URL.EncodeToString(sum[:])
}

func (l Login) check() error {
	if l.State.IsZero() || l.Nonce.IsZero() || l.Verifier.IsZero() {
		return errors.New("oidc: the login has no state, nonce, or verifier")
	}
	return nil
}

// checkRedirectURI requires an absolute http or https address without a fragment (RFC 6749 section 3.1.2). http is
// for a port that the operator set to plain HTTP (decision 0019).
func checkRedirectURI(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Opaque != "" {
		return errors.New("oidc: the callback address must be an absolute http or https address")
	}
	if u.Fragment != "" || strings.ContainsAny(s, "# \t") || hasControl(s) {
		return errors.New("oidc: the callback address must not have a fragment or a space")
	}
	return nil
}

// AuthURL returns the address to send the browser to: the authorization endpoint with response_type=code, the
// client ID, the callback address, the scopes, state, nonce, and the S256 challenge (Core 3.1.2.1, RFC 7636
// section 4.3). A query of the endpoint is kept (RFC 6749 section 3.1) unless it names one of these parameters.
func AuthURL(p *Provider, cfg Config, redirectURI string, l Login) (string, error) {
	if err := cfg.validate(); err != nil {
		return "", err
	}
	if err := checkRedirectURI(redirectURI); err != nil {
		return "", err
	}
	if err := l.check(); err != nil {
		return "", err
	}
	u, err := url.Parse(p.authEndpoint)
	if err != nil {
		return "", errors.New("oidc: the authorization endpoint is not an address")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", errors.New("oidc: the query of the authorization endpoint cannot be read")
	}
	params := map[string]string{
		"response_type":         "code",
		"client_id":             cfg.ClientID,
		"redirect_uri":          redirectURI,
		"scope":                 strings.Join(cfg.Scopes, " "),
		"state":                 l.State.Reveal(),
		"nonce":                 l.Nonce.Reveal(),
		"code_challenge":        challenge(l.Verifier.Reveal()),
		"code_challenge_method": "S256",
	}
	for name, value := range params {
		if q.Has(name) {
			return "", fmt.Errorf("oidc: the authorization endpoint already has the parameter %s", name)
		}
		q.Set(name, value)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// CheckCallback checks the query of the callback and returns the authorization code. In this order: the iss
// parameter (RFC 9207 section 2.4), state in constant time (RFC 6749 section 10.12), an error response, the code.
// A parameter that appears twice is refused (RFC 6749 section 3.1).
func CheckCallback(p *Provider, rawQuery string, l Login) (Secret, error) {
	if err := l.check(); err != nil {
		return Secret{}, err
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return Secret{}, errors.New("oidc: the callback query cannot be read")
	}
	for name, values := range q {
		if len(values) > 1 {
			return Secret{}, fmt.Errorf("oidc: the callback has the parameter %s more than once", safeName(name))
		}
	}
	if err := checkIss(p, q); err != nil {
		return Secret{}, err
	}
	state := q.Get("state")
	if subtle.ConstantTimeCompare([]byte(state), []byte(l.State.Reveal())) != 1 {
		return Secret{}, errors.New("oidc: the state of the callback does not match this login")
	}
	if q.Has("error") {
		return Secret{}, providerError(q.Get("error"))
	}
	code := q.Get("code")
	if !isVSChars(code) || len(code) > maxCodeBytes {
		return Secret{}, fmt.Errorf("oidc: the callback has no code, or one longer than %d bytes", maxCodeBytes)
	}
	return NewSecret(code), nil
}

// checkIss applies RFC 9207 section 2.4. A provider that advertises the iss parameter must send it, equal to the
// issuer, which refuses a response of another provider mixed into this login. A provider that does not advertise
// it must not send it: the section says such responses "SHOULD" be discarded.
func checkIss(p *Provider, q url.Values) error {
	iss, has := q.Get("iss"), q.Has("iss")
	switch {
	case p.issParameter && !has:
		return errors.New("oidc: the callback has no iss parameter, and the provider advertises it")
	case !p.issParameter && has:
		return errors.New("oidc: the callback has an iss parameter, and the provider does not advertise it")
	case has && iss != p.issuer:
		return errors.New("oidc: the iss parameter of the callback is not the configured issuer")
	}
	return nil
}

// providerError names the error code of RFC 6749 section 4.1.2.1 when it has the allowed characters and a short
// length. error_description is free text of the provider and is never shown.
func providerError(code string) error {
	if len(code) > maxErrorBytes || !isErrorCode(code) {
		return errors.New("oidc: the provider refused the login")
	}
	return fmt.Errorf("oidc: the provider refused the login: %s", code)
}

// isErrorCode reports whether s matches error = 1*( %x20-21 / %x23-5B / %x5D-7E ) (RFC 6749 Appendix A.7).
func isErrorCode(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// safeName returns a parameter name for an error message, or a placeholder when it is long or not plain. 32
// bytes is longer than every parameter name of RFC 6749 and RFC 9207.
func safeName(name string) string {
	if len(name) > 32 || !isScopeToken(name) || strings.ContainsAny(name, "<>&'") {
		return "(name not shown)"
	}
	return name
}
