// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package oidc checks an OpenID Connect login of the authorization code flow with PKCE: the provider's discovery
// document, its key set, the authorization request and response, the token response, and the ID token
// (OpenID Connect Core 1.0, https://openid.net/specs/openid-connect-core-1_0.html). It sends no request itself:
// the caller fetches documents through the client of internal/upstream and sends the requests this package builds.
package oidc

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Config is the part of the [oidc] settings that the checks need.
type Config struct {
	// Issuer is oidc.issuer. It is compared byte for byte with the discovery document and the ID token.
	Issuer string
	// ClientID is oidc.client_id.
	ClientID string
	// Scopes is oidc.scopes. It must contain "openid".
	Scopes []string
	// GroupsClaim is oidc.role_claim, the name of the claim that lists the groups of a user.
	GroupsClaim string
	// Algorithms narrows the signature algorithms of the ID token to a part of DefaultAlgorithms. Empty means all of
	// DefaultAlgorithms.
	Algorithms []string
}

// DefaultAlgorithms returns the fixed list of decision 0023: RS256, which every provider has to offer (OpenID
// Connect Discovery 1.0, section 3), and ES256. Config.Algorithms can only narrow it.
func DefaultAlgorithms() []string { return []string{"RS256", "ES256"} }

func (c Config) validate() error {
	if err := checkIssuer(c.Issuer); err != nil {
		return err
	}
	if !isVSChars(c.ClientID) {
		return errors.New("oidc: the client ID must be set and hold only visible ASCII characters")
	}
	if err := checkScopes(c.Scopes); err != nil {
		return err
	}
	if c.GroupsClaim == "" || hasControl(c.GroupsClaim) {
		return errors.New("oidc: the groups claim must be set and hold no control character")
	}
	return checkAlgorithms(c.algorithms())
}

func (c Config) algorithms() []string {
	if len(c.Algorithms) == 0 {
		return DefaultAlgorithms()
	}
	return c.Algorithms
}

// checkIssuer applies the Issuer Identifier rules of OpenID Connect Core 1.0, section 1.2: an https URL with a host,
// no query, and no fragment.
func checkIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" {
		return errors.New("oidc: the issuer must be an https address with a host")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(issuer, "#? \t") {
		return errors.New("oidc: the issuer must not have a query or a fragment")
	}
	return nil
}

// checkScopes requires "openid" (Core 3.1.2.1) and the scope-token characters of RFC 6749, section 3.3.
func checkScopes(scopes []string) error {
	if !slices.Contains(scopes, "openid") {
		return errors.New(`oidc: the scopes must contain "openid"`)
	}
	seen := map[string]bool{}
	for _, s := range scopes {
		if !isScopeToken(s) {
			return fmt.Errorf("oidc: scope %q holds a character that RFC 6749 section 3.3 does not allow", s)
		}
		if seen[s] {
			return fmt.Errorf("oidc: scope %q is listed twice", s)
		}
		seen[s] = true
	}
	return nil
}

// isScopeToken reports whether s matches scope-token = 1*( %x21 / %x23-5B / %x5D-7E ).
func isScopeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func checkAlgorithms(list []string) error {
	seen := map[string]bool{}
	for _, name := range list {
		if _, ok := algorithms[name]; !ok {
			return fmt.Errorf("oidc: signature algorithm %q is not supported; supported are %s",
				name, strings.Join(supportedAlgorithms(), ", "))
		}
		if seen[name] {
			return fmt.Errorf("oidc: signature algorithm %q is listed twice", name)
		}
		seen[name] = true
	}
	return nil
}
