// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	// clockSkew is how far the clock of the provider may run ahead of mirror's for iat and nbf. RFC 7519 section
	// 4.1.5 allows "some small leeway, usually no more than a few minutes"; one minute is the low end. exp gets
	// none: the ID token is checked right after the provider issued it.
	clockSkew = time.Minute
	// maxTokenAge is the oldest iat accepted (Core 3.1.3.7 step 10). It is the 10 minute lifetime of the login
	// cookie in docs/concepts/05-roles-and-auth.md: a token issued before that cannot belong to this login.
	maxTokenAge = 10 * time.Minute
	// maxSubjectBytes is the length limit of sub: "It MUST NOT exceed 255 ASCII characters" (Core section 2).
	maxSubjectBytes = 255
)

// Verifier checks the ID tokens of one provider. It is safe for concurrent use.
type Verifier struct {
	cfg      Config
	provider *Provider
	keys     *KeySet
	now      func() time.Time
}

// NewVerifier returns a verifier for the tokens of p, signed with a key of keys. now is the clock.
func NewVerifier(cfg Config, p *Provider, keys *KeySet, now func() time.Time) (*Verifier, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if p == nil || keys == nil || now == nil {
		return nil, errors.New("oidc: the verifier needs a provider, a key set, and a clock")
	}
	if p.issuer != cfg.Issuer {
		return nil, errors.New("oidc: the provider is not the one of the config")
	}
	// The provider's list came from the config it was parsed with. A narrower config must not be widened by it.
	allowed := cfg.algorithms()
	for _, a := range p.algorithms {
		if !slices.Contains(allowed, a) {
			return nil, fmt.Errorf("oidc: the provider allows %s and the config does not; parse it with this config", a)
		}
	}
	return &Verifier{cfg: cfg, provider: p, keys: keys, now: now}, nil
}

// Verify checks an ID token from the token response of this login and returns its user. It checks the JWS header
// and the signature, then the claims of Core 3.1.3.7: iss, aud, azp, exp, iat, nbf, nonce, and at_hash
// (Core 3.1.3.8) when present. nonce is the one of the login; accessToken is the one of the same token response.
//
// One set of claims can have several valid token strings: an ECDSA signature (r, s) is also valid as (r, n-s), and
// the RFCs do not require one form. A replay check must therefore use iss, sub, and nonce, never the token string.
func (v *Verifier) Verify(idToken, nonce, accessToken Secret) (*User, error) {
	if nonce.IsZero() {
		return nil, errors.New("oidc: the login has no nonce")
	}
	t, err := parseJWS(idToken.Reveal())
	if err != nil {
		return nil, err
	}
	// The algorithm must be on the allow list before anything else uses it: the token never picks the kind of key
	// (RFC 8725 section 3.1).
	if !slices.Contains(v.provider.algorithms, t.alg) {
		return nil, fmt.Errorf("oidc: the ID token algorithm is not one of %v", v.provider.algorithms)
	}
	key, err := v.keys.lookup(t.kid, t.hasKID, t.alg)
	if err != nil {
		return nil, err
	}
	alg := algorithms[t.alg]
	if err := verifySignature(alg, key.pub, t.input, t.signature); err != nil {
		if !t.hasKID {
			// Without a kid the token cannot name a new key, so a rotation looks like a wrong signature.
			return nil, fmt.Errorf("oidc: ID token: %w: %w", err, errOnlyKeyFailed)
		}
		return nil, fmt.Errorf("oidc: ID token: %w", err)
	}
	claims, err := parseObject(t.payload)
	if err != nil {
		return nil, fmt.Errorf("oidc: ID token claims: %w", err)
	}
	if err := v.checkClaims(claims, nonce); err != nil {
		return nil, fmt.Errorf("oidc: ID token: %w", err)
	}
	if err := checkAtHash(claims, alg, accessToken); err != nil {
		return nil, fmt.Errorf("oidc: ID token: %w", err)
	}
	return userFromClaims(claims, v.cfg)
}

func (v *Verifier) checkClaims(c object, nonce Secret) error {
	iss, err := c.reqStr("iss")
	if err != nil {
		return err
	}
	if iss != v.cfg.Issuer {
		return errors.New("iss is not the configured issuer")
	}
	if err := v.checkAudience(c); err != nil {
		return err
	}
	if err := v.checkTimes(c); err != nil {
		return err
	}
	got, err := c.reqStr("nonce")
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(nonce.Reveal())) != 1 {
		return errors.New("nonce does not match this login")
	}
	return nil
}

// checkAudience requires aud to hold the client ID and nothing else. Core 3.1.3.7 step 3 refuses audiences "not
// trusted by the Client", and mirror trusts no other. azp, when present, must be the client ID (step 5).
func (v *Verifier) checkAudience(c object) error {
	var aud []string
	if first(c["aud"]) == '"' {
		s, err := c.reqStr("aud")
		if err != nil {
			return err
		}
		aud = []string{s}
	} else {
		list, ok, err := c.strList("aud")
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("aud is missing")
		}
		aud = list
	}
	if len(aud) == 0 {
		return errors.New("aud is empty")
	}
	for _, a := range aud {
		if a != v.cfg.ClientID {
			return errors.New("aud names an audience other than the client ID")
		}
	}
	azp, hasAzp, err := c.str("azp")
	if err != nil {
		return err
	}
	if hasAzp && azp != v.cfg.ClientID {
		return errors.New("azp is not the client ID")
	}
	return nil
}

// checkTimes applies exp (Core 3.1.3.7 step 9), iat (step 10), and nbf (RFC 7519 section 4.1.5).
func (v *Verifier) checkTimes(c object) error {
	now := v.now()
	exp, ok, err := c.numericDate("exp")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("exp is missing")
	}
	if !now.Before(exp) {
		return errors.New("the token has expired")
	}
	iat, ok, err := c.numericDate("iat")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("iat is missing")
	}
	if iat.After(now.Add(clockSkew)) {
		return errors.New("iat is in the future")
	}
	if iat.Before(now.Add(-maxTokenAge - clockSkew)) {
		return fmt.Errorf("iat is more than %s ago", maxTokenAge)
	}
	nbf, ok, err := c.numericDate("nbf")
	if err != nil {
		return err
	}
	if ok && nbf.After(now.Add(clockSkew)) {
		return errors.New("the token is not valid yet (nbf)")
	}
	return nil
}

// checkAtHash checks at_hash when present: the base64url of the left half of the hash of the access token, with
// the hash of alg (Core 3.1.3.6 and 3.1.3.8).
func checkAtHash(c object, alg algorithm, accessToken Secret) error {
	got, ok, err := c.str("at_hash")
	if err != nil || !ok {
		return err
	}
	if accessToken.IsZero() {
		return errors.New("at_hash is present and there is no access token to compare")
	}
	h := alg.hash.New()
	h.Write([]byte(accessToken.Reveal()))
	sum := h.Sum(nil)
	want := b64URL.EncodeToString(sum[:len(sum)/2])
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return errors.New("at_hash does not match the access token")
	}
	return nil
}
