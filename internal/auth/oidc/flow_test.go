// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

const testCallback = "https://mirror.example.com/oidc/callback"

// login runs one whole login against the mock and returns the user or the error of Begin or Finish.
func login(t *testing.T, m *mockProvider, c *Client, tamper func(string) string) (*User, error) {
	t.Helper()
	ctx := context.Background()
	l, authURL, err := c.Begin(ctx, testCallback)
	if err != nil {
		return nil, err
	}
	q := m.callback(t, authURL)
	if tamper != nil {
		q = tamper(q)
	}
	return c.Finish(ctx, q, l, testCallback)
}

// TestFlowLogsIn logs in against the mock with the groups once in the ID token and once from the UserInfo
// endpoint, with a client secret and without one.
func TestFlowLogsIn(t *testing.T) {
	cases := []struct {
		name          string
		secret        string
		groupsInToken bool
		want          string
	}{
		{"groups in the ID token, no secret", "", true, "engineering"},
		{"groups from UserInfo, no secret", "", false, "mirror-admins"},
		{"groups in the ID token, client secret", "s3cret", true, "engineering"},
		{"groups from UserInfo, client secret", "s3cret", false, "mirror-admins"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMock(t)
			m.set(func(m *mockProvider) { m.secret, m.groupsInToken = tc.secret, tc.groupsInToken })
			u, err := login(t, m, m.client(t, tc.secret), nil)
			if err != nil {
				t.Fatal(err)
			}
			if u.Issuer != m.issuer || u.Subject != "user-1" || !u.HasGroups || !slices.Equal(u.Groups, []string{tc.want}) ||
				u.PreferredUsername != "olga" {
				t.Errorf("user %+v, want subject user-1 with group %s", u, tc.want)
			}
		})
	}
}

func setQuery(name, value string) func(string) string {
	return func(raw string) string {
		q, _ := url.ParseQuery(raw)
		if value == "" {
			q.Del(name)
		} else {
			q.Set(name, value)
		}
		return q.Encode()
	}
}

// wrongAnswer is a provider that answers wrongly: setup changes the mock, tamper the callback query. want is a part
// of the error that ends the login.
type wrongAnswer struct {
	name   string
	setup  func(m *mockProvider)
	tamper func(string) string
	want   string
}

// wrongTokens are ID tokens that fail a check of RFC 8725 or OpenID Connect Core 1.0, section 3.1.3.7.
func wrongTokens() []wrongAnswer {
	k := keysOnce()
	return []wrongAnswer{
		{"wrong signature", func(m *mockProvider) {
			m.token = func(tok *idToken) {
				tok.sign = func(in string) string {
					sig := signBytes(m.t, "RS256", tok.key, []byte(in))
					sig[0] ^= 1
					return in + "." + b64(sig)
				}
			}
		}, nil, "signature"},
		{"key that mirror does not know", func(m *mockProvider) {
			m.token = func(tok *idToken) { tok.key, tok.header["kid"] = k.rsa2, "key-9" }
		}, nil, "no key with the kid"},
		{"algorithm off the list", func(m *mockProvider) {
			m.token = func(tok *idToken) { tok.header["alg"] = "RS512" }
		}, nil, "algorithm is not one of"},
		{"HMAC with the public key", func(m *mockProvider) { m.token = m.hmacWithPublicKey }, nil,
			"algorithm is not one of"},
		{"algorithm none", func(m *mockProvider) {
			m.token = func(tok *idToken) {
				tok.header["alg"] = "none"
				tok.sign = func(in string) string { return in + "." }
			}
		}, nil, "part 3 of the ID token"},
		{"no algorithm", func(m *mockProvider) {
			m.token = func(tok *idToken) { delete(tok.header, "alg") }
		}, nil, "alg is missing"},
		{"wrong issuer", func(m *mockProvider) {
			m.token = func(tok *idToken) { tok.claims["iss"] = "https://evil.example.com/" }
		}, nil, "iss"},
		{"wrong audience", func(m *mockProvider) {
			m.token = func(tok *idToken) { tok.claims["aud"] = "another-client" }
		}, nil, "aud"},
		{"expired token", func(m *mockProvider) {
			m.token = func(tok *idToken) { tok.claims["exp"] = testNow.Add(-time.Second).Unix() }
		}, nil, "expired"},
		{"wrong nonce", func(m *mockProvider) {
			m.token = func(tok *idToken) { tok.claims["nonce"] = "another-nonce" }
		}, nil, "nonce"},
	}
}

// wrongExchanges are callbacks, documents, and answers that fail a check of the flow.
func wrongExchanges() []wrongAnswer {
	return []wrongAnswer{
		{"wrong state", nil, setQuery("state", "another-state"), "state of the callback"},
		{"no iss parameter", nil, setQuery("iss", ""), "no iss parameter"},
		{"iss parameter of another provider", nil, setQuery("iss", "https://evil.example.com/"), "iss parameter"},
		{"discovery issuer differs", func(m *mockProvider) {
			m.discovery = func(d map[string]any) { d["issuer"] = "https://evil.example.com/" }
		}, nil, "issuer"},
		{"oversized discovery document", func(m *mockProvider) {
			m.discovery = func(d map[string]any) { d["pad"] = strings.Repeat("a", maxDiscoveryBytes) }
		}, nil, "larger than"},
		{"oversized token response", func(m *mockProvider) { m.tokenBody = oversized() }, nil, "larger than"},
		{"redirect of the discovery to another host", func(m *mockProvider) {
			m.redirect = "/.well-known/openid-configuration"
		}, nil, "redirected"},
		{"redirect of the key set to another host", func(m *mockProvider) { m.redirect = "/keys" }, nil,
			"redirected"},
		{"redirect of the token request to another host", func(m *mockProvider) { m.redirect = "/token" }, nil,
			"redirected"},
		{"redirect of UserInfo to another host", func(m *mockProvider) {
			m.groupsInToken, m.redirect = false, "/userinfo"
		}, nil, "redirected"},
		{"UserInfo of another user", func(m *mockProvider) {
			m.groupsInToken, m.userInfoSub = false, "user-2"
		}, nil, "sub is not the sub"},
	}
}

// TestFlowRefusesWrongAnswers has one case for each wrong answer of the provider that issue #96 lists, and a few
// more. Each must end the login.
func TestFlowRefusesWrongAnswers(t *testing.T) {
	for _, tc := range append(wrongTokens(), wrongExchanges()...) {
		t.Run(tc.name, func(t *testing.T) {
			m := newMock(t)
			if tc.setup != nil {
				m.set(tc.setup)
			}
			u, err := login(t, m, m.client(t, ""), tc.tamper)
			if u != nil {
				t.Errorf("got user %+v", u)
			}
			wantErr(t, err, tc.want)
		})
	}
}

// TestFlowCodeUsedOnce sends the same callback twice. The provider refuses the second token request
// (RFC 6749 section 4.1.2: a code is used once), so the second login ends.
func TestFlowCodeUsedOnce(t *testing.T) {
	m := newMock(t)
	c := m.client(t, "")
	ctx := context.Background()
	l, authURL, err := c.Begin(ctx, testCallback)
	if err != nil {
		t.Fatal(err)
	}
	q := m.callback(t, authURL)
	if _, err := c.Finish(ctx, q, l, testCallback); err != nil {
		t.Fatal(err)
	}
	_, err = c.Finish(ctx, q, l, testCallback)
	wantErr(t, err, "invalid_grant")
}

// TestFlowKeyRotation changes the key of the provider. The next login works without a new client, once the gap
// since the last fetch of the key set is over; inside the gap the key set is not fetched again.
func TestFlowKeyRotation(t *testing.T) {
	m := newMock(t)
	c := m.client(t, "")
	if _, err := login(t, m, c, nil); err != nil {
		t.Fatal(err)
	}
	m.rotate()
	_, err := login(t, m, c, nil)
	wantErr(t, err, "less than 10 seconds")
	m.clock.add(retryGap)
	if _, err := login(t, m, c, nil); err != nil {
		t.Fatalf("login after the rotation: %v", err)
	}
	if _, err := login(t, m, c, nil); err != nil {
		t.Fatalf("second login after the rotation: %v", err)
	}
}

// TestFlowRotationToBrokenKeys rotates to a key set that cannot be read: the login ends with both causes.
func TestFlowRotationToBrokenKeys(t *testing.T) {
	m := newMock(t)
	c := m.client(t, "")
	if _, err := login(t, m, c, nil); err != nil {
		t.Fatal(err)
	}
	m.rotate()
	m.set(func(m *mockProvider) { m.keys = nil })
	m.clock.add(retryGap)
	_, err := login(t, m, c, nil)
	wantErr(t, err, "no key with the kid")
	wantErr(t, err, "key set")
}

// TestFlowProviderDown checks that a provider that does not answer refuses the login, that the next try within
// the gap sends no request, and that the login works once the provider is back.
func TestFlowProviderDown(t *testing.T) {
	m := newMock(t)
	m.set(func(m *mockProvider) { m.down = true })
	c := m.client(t, "")
	for range 2 {
		if _, err := login(t, m, c, nil); !errors.Is(err, ErrProviderDown) {
			t.Fatalf("error %v, want ErrProviderDown", err)
		}
	}
	if m.discoveryCount() != 1 {
		t.Errorf("%d discoveries within the gap, want 1", m.discoveryCount())
	}
	m.set(func(m *mockProvider) { m.down = false })
	m.clock.add(retryGap)
	if _, err := login(t, m, c, nil); err != nil {
		t.Fatal(err)
	}
}

// TestNewClientRefuses checks the options that NewClient refuses, and an endpoint client that cannot be built.
func TestNewClientRefuses(t *testing.T) {
	m := newMock(t)
	h := getter{m.srv.Client()}
	ok := Options{Config: m.config(), Discovery: h, Now: m.clock.Now,
		Endpoints: func(*Provider) (HTTP, error) { return h, nil }}
	bad := ok
	bad.Config.ClientID = ""
	if _, err := NewClient(bad); err == nil {
		t.Error("a config without a client ID was accepted")
	}
	bad = ok
	bad.Endpoints = nil
	if _, err := NewClient(bad); err == nil {
		t.Error("options without an endpoint client were accepted")
	}
	bad = ok
	bad.Endpoints = func(*Provider) (HTTP, error) { return nil, errNetwork }
	c, err := NewClient(bad)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.Begin(context.Background(), testCallback)
	wantErr(t, err, "client for the endpoints")
	_, _, err = m.client(t, "").Begin(context.Background(), "not an address")
	wantErr(t, err, "callback address")
}

// noAnswer is a client that returns neither an answer nor an error.
type noAnswer struct{ getter }

func (noAnswer) Do(*http.Request) (*http.Response, error) { return nil, nil }

// TestSendRefusesNoAnswer checks that a client that returns no answer and no error ends the login.
func TestSendRefusesNoAnswer(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, testIssuer, nil)
	_, err := send(noAnswer{}, req)
	wantErr(t, err, "no answer")
}

// TestFlowStageErrors checks that a refusal names its stage, so that a caller can log the stage without the text
// of the provider.
func TestFlowStageErrors(t *testing.T) {
	stages := map[string]error{"wrong state": ErrCallback, "oversized token response": ErrToken,
		"wrong signature": ErrIDToken, "UserInfo of another user": ErrUserInfo}
	for _, tc := range append(wrongTokens(), wrongExchanges()...) {
		stage, ok := stages[tc.name]
		if !ok {
			continue
		}
		delete(stages, tc.name)
		m := newMock(t)
		if tc.setup != nil {
			m.set(tc.setup)
		}
		if _, err := login(t, m, m.client(t, ""), tc.tamper); !errors.Is(err, stage) {
			t.Errorf("%s: %v, want %v", tc.name, err, stage)
		}
	}
	if len(stages) != 0 {
		t.Errorf("no case for %v", stages)
	}
}
