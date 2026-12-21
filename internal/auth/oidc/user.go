// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// maxUserInfoBytes bounds the answer of the UserInfo endpoint, the same as an ID token.
const maxUserInfoBytes = maxTokenBytes

// User is the person an ID token names.
type User struct {
	// Issuer and Subject together are the identity: Core 5.7 calls them "the only Claims that an RP can rely upon"
	// as a stable identifier.
	Issuer  string
	Subject string
	// Email and Name are for display only. Core 5.7: they "MUST NOT be used as unique identifiers"; a provider may
	// change them or give them to another person.
	Email string
	Name  string
	// PreferredUsername is the preferred_username claim (Core 5.1). It may become the user name in mirror at the
	// first login, never the identity: Core 5.1 says it "MUST NOT" be relied upon to be unique.
	PreferredUsername string
	// Groups lists the groups of the groups claim. HasGroups is false when the ID token has no such claim; the
	// caller then asks the UserInfo endpoint.
	Groups    []string
	HasGroups bool
}

func userFromClaims(c object, cfg Config) (*User, error) {
	sub, err := c.reqStr("sub")
	if err != nil {
		return nil, fmt.Errorf("oidc: ID token: %w", err)
	}
	if err := checkSubject(sub); err != nil {
		return nil, err
	}
	u := &User{Issuer: cfg.Issuer, Subject: sub}
	for _, f := range []struct {
		name string
		dst  *string
	}{{"email", &u.Email}, {"name", &u.Name}, {"preferred_username", &u.PreferredUsername}} {
		s, _, err := c.str(f.name)
		if err != nil {
			return nil, fmt.Errorf("oidc: ID token: %w", err)
		}
		if hasControl(s) {
			return nil, fmt.Errorf("oidc: ID token: %s holds a control character", f.name)
		}
		*f.dst = s
	}
	u.Groups, u.HasGroups, err = groups(c, cfg.GroupsClaim)
	if err != nil {
		return nil, fmt.Errorf("oidc: ID token: %w", err)
	}
	return u, nil
}

// checkSubject requires 1 to 255 printable ASCII characters (Core section 2).
func checkSubject(sub string) error {
	if len(sub) > maxSubjectBytes || !isVSChars(sub) {
		return fmt.Errorf("oidc: sub is longer than %d characters or not printable ASCII", maxSubjectBytes)
	}
	return nil
}

// groups reads the groups claim: a list of strings, or one string that is one group, as some providers write a
// claim with a single value. No entry may be empty or hold a control character. The claim is not standard (Core
// 5.1), so its name is a setting.
func groups(c object, name string) ([]string, bool, error) {
	var list []string
	var ok bool
	var err error
	if raw, has := c[name]; has && first(raw) == '"' {
		s, derr := decodeString(raw)
		if derr != nil {
			return nil, true, fmt.Errorf("%s %w", name, derr)
		}
		list, ok = []string{s}, true
	} else {
		list, ok, err = c.strList(name)
	}
	if err != nil || !ok {
		return nil, ok, err
	}
	for _, g := range list {
		if g == "" || hasControl(g) {
			return nil, true, fmt.Errorf("an entry of %s is empty or holds a control character", name)
		}
	}
	return list, true, nil
}

// NewUserInfoRequest builds the GET to the UserInfo endpoint with the access token as a bearer token (Core 5.3.1).
// The caller sends it through the client of internal/upstream.
func NewUserInfoRequest(ctx context.Context, p *Provider, accessToken Secret) (*http.Request, error) {
	if p.userInfo == "" {
		return nil, errors.New("oidc: the provider has no UserInfo endpoint")
	}
	if !isB64Token(accessToken.Reveal()) {
		return nil, errors.New("oidc: the access token is not a bearer token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.userInfo, nil)
	if err != nil {
		return nil, errors.New("oidc: the UserInfo request cannot be built")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken.Reveal())
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// ReadUserInfo reads the groups from a UserInfo answer for u, whose ID token had none, and adds them to u. The
// answer counts only when its sub equals u.Subject (Core 5.3.2); otherwise it could carry the groups of another
// user. Only a JSON answer is read: a signed or encrypted answer (application/jwt) is refused. The caller closes the
// body.
func ReadUserInfo(resp *http.Response, cfg Config, u *User) error {
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oidc: the UserInfo endpoint answered with status %d", resp.StatusCode)
	}
	body, err := readBody(resp, maxUserInfoBytes, "application/json")
	if err != nil {
		return fmt.Errorf("oidc: UserInfo: %w", err)
	}
	return parseUserInfo(body, cfg, u)
}

func parseUserInfo(data []byte, cfg Config, u *User) error {
	if u.HasGroups {
		return errors.New("oidc: UserInfo: the ID token has the groups already")
	}
	if len(data) > maxUserInfoBytes {
		return fmt.Errorf("oidc: UserInfo answer is larger than %d bytes", maxUserInfoBytes)
	}
	obj, err := parseObject(data)
	if err != nil {
		return fmt.Errorf("oidc: UserInfo: %w", err)
	}
	sub, err := obj.reqStr("sub")
	if err != nil {
		return fmt.Errorf("oidc: UserInfo: %w", err)
	}
	if sub != u.Subject {
		return errors.New("oidc: UserInfo: sub is not the sub of the ID token")
	}
	list, ok, err := groups(obj, cfg.GroupsClaim)
	if err != nil {
		return fmt.Errorf("oidc: UserInfo: %w", err)
	}
	u.Groups, u.HasGroups = list, ok
	return nil
}
