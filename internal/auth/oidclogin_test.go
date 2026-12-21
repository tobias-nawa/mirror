// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth/oidc"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

const (
	userCallback  = "https://mirror.example.com/user/oidc/callback"
	adminCallback = "https://mirror.example.com/admin/oidc/callback"
)

// fakeFlow stands in for the protocol, which the oidc package tests against its mock provider.
type fakeFlow struct {
	begun     int
	groups    []string
	beginErr  error
	finishErr error
	finished  int
}

func (f *fakeFlow) Begin(context.Context, string) (oidc.Login, string, error) {
	f.begun++
	return oidc.NewLogin(), "https://idp.example.com/authorize?state=x", f.beginErr
}

func (f *fakeFlow) Finish(context.Context, string, oidc.Login, string) (*oidc.User, error) {
	f.finished++
	if f.finishErr != nil {
		return nil, f.finishErr
	}
	return &oidc.User{Issuer: "https://idp.example.com/", Subject: "u1", Email: "a@example.com", Name: "A",
		Groups: f.groups, HasGroups: true}, nil
}

var userOrigin = Origin{Port: UserPort, Address: testAddr}

var testRoleMap = map[string]Role{"engineering": Developer, "mirror-security": SecurityAdmin, "mirror-admins": Admin}

func newTestOIDC(f *fakeFlow, c *clock) *OIDC {
	return &OIDC{flow: f, roleMap: testRoleMap, now: c.now, logins: pendingLogins{m: map[[32]byte]pendingLogin{}}}
}

// TestOIDCLoginRole checks the role of a login by its groups: the highest mapped role counts, and no mapped group
// leaves it empty. The callback refuses neither: LoginOIDC stores the role of a known user first.
func TestOIDCLoginRole(t *testing.T) {
	cases := []struct {
		name   string
		port   Port
		groups []string
		want   Role
		err    error
	}{
		{"developer", UserPort, []string{"other", "engineering"}, Developer, nil},
		{"highest of several", UserPort, []string{"engineering", "mirror-admins", "mirror-security"}, Admin, nil},
		{"security admin on the admin port", AdminPort, []string{"mirror-security"}, SecurityAdmin, nil},
		{"developer on the admin port", AdminPort, []string{"engineering"}, Developer, nil},
		{"no mapped group", UserPort, []string{"other"}, "", nil},
		{"no group", UserPort, nil, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
			o := newTestOIDC(&fakeFlow{groups: tc.groups}, c)
			cb := userCallback
			if tc.port == AdminPort {
				cb = adminCallback
			}
			cookie, _, err := o.Start(context.Background(), Origin{Port: tc.port, Address: testAddr}, cb, "")
			if err != nil {
				t.Fatal(err)
			}
			id, err := o.Callback(context.Background(), tc.port, cookie.Reveal(), cb, "code=c&state=s")
			if !errors.Is(err, tc.err) || id.Role != tc.want {
				t.Fatalf("role %q, error %v; want %q, %v", id.Role, err, tc.want, tc.err)
			}
			if tc.err == nil && (id.Issuer != "https://idp.example.com/" || id.Subject != "u1") {
				t.Errorf("identity %+v", id)
			}
		})
	}
}

// TestOIDCCallbackRefuses checks that a callback works once, only before the record expires, and only on the port
// and with the callback address where the login started.
func TestOIDCCallbackRefuses(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		run   func(o *OIDC, c *clock, cookie string) error
		calls int
		// kept is true when the refusal leaves the record of the login alone.
		kept bool
	}{
		{"unknown cookie", func(o *OIDC, _ *clock, _ string) error {
			_, err := o.Callback(ctx, UserPort, "another", userCallback, "")
			return err
		}, 0, true},
		{"used twice", func(o *OIDC, _ *clock, cookie string) error {
			if _, err := o.Callback(ctx, UserPort, cookie, userCallback, ""); err != nil {
				return err
			}
			_, err := o.Callback(ctx, UserPort, cookie, userCallback, "")
			return err
		}, 1, false},
		{"expired", func(o *OIDC, c *clock, cookie string) error {
			c.advance(oidcLoginLife)
			_, err := o.Callback(ctx, UserPort, cookie, userCallback, "")
			return err
		}, 0, false},
		{"other port", func(o *OIDC, _ *clock, cookie string) error {
			_, err := o.Callback(ctx, AdminPort, cookie, userCallback, "")
			return err
		}, 0, false},
		{"other callback address", func(o *OIDC, _ *clock, cookie string) error {
			_, err := o.Callback(ctx, UserPort, cookie, adminCallback, "")
			return err
		}, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
			f := &fakeFlow{groups: []string{"engineering"}}
			o := newTestOIDC(f, c)
			cookie, _, err := o.Start(ctx, userOrigin, userCallback, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.run(o, c, cookie.Reveal()); !errors.Is(err, ErrOIDCLogin) {
				t.Errorf("error %v, want ErrOIDCLogin", err)
			}
			if f.finished != tc.calls {
				t.Errorf("the provider was asked %d times, want %d", f.finished, tc.calls)
			}
			_, err = o.Callback(ctx, UserPort, cookie.Reveal(), userCallback, "")
			if kept := !errors.Is(err, ErrOIDCLogin); kept != tc.kept {
				t.Errorf("the record was kept: %v, want %v (error %v)", kept, tc.kept, err)
			}
		})
	}
}

var errProvider = errors.New("provider refused")

// TestOIDCStartAndFinishFail checks a start on a port without OIDC login, and that the errors of the protocol end
// the login.
func TestOIDCStartAndFinishFail(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	if _, _, err := newTestOIDC(&fakeFlow{}, c).Start(ctx, Origin{Port: RepositoryPort, Address: testAddr}, userCallback, ""); err == nil {
		t.Error("a login on the repository port was started")
	}
	if _, _, err := newTestOIDC(&fakeFlow{beginErr: errProvider}, c).Start(ctx, userOrigin, userCallback, ""); !errors.Is(err,
		errProvider) {
		t.Errorf("start error %v", err)
	}
	o := newTestOIDC(&fakeFlow{finishErr: errProvider}, c)
	cookie, _, err := o.Start(ctx, userOrigin, userCallback, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Callback(ctx, UserPort, cookie.Reveal(), userCallback, ""); !errors.Is(err, errProvider) {
		t.Errorf("callback error %v", err)
	}
}

// clientAddr returns the i-th address of the private network with the first byte 10.
func clientAddr(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
}

// TestPendingLoginsBound fills the open logins from many clients. A new client is refused before the provider is
// asked; a client with an open login pushes out its own oldest one; expired logins make room for anyone.
func TestPendingLoginsBound(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	f := &fakeFlow{}
	o := newTestOIDC(f, c)
	for i := range maxPendingLogins {
		rec := pendingLogin{client: ClientKey(clientAddr(i)), expires: c.now().Add(oidcLoginLife)}
		if err := o.logins.add(strconv.Itoa(i), rec, c.now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := o.Start(context.Background(), userOrigin, userCallback, ""); !errors.Is(err, ErrTooManyLogins) {
		t.Fatalf("error %v, want ErrTooManyLogins", err)
	}
	if f.begun != 0 {
		t.Errorf("the provider was asked %d times with a full table", f.begun)
	}
	known := Origin{Port: UserPort, Address: clientAddr(7)}
	if _, _, err := o.Start(context.Background(), known, userCallback, ""); err != nil {
		t.Fatalf("a client with an open login: %v", err)
	}
	if _, ok := o.logins.take("7", c.now()); ok || len(o.logins.m) != maxPendingLogins {
		t.Errorf("the open login of the client was not pushed out: %d records", len(o.logins.m))
	}
	c.advance(oidcLoginLife)
	if _, _, err := o.Start(context.Background(), userOrigin, userCallback, ""); err != nil {
		t.Fatal(err)
	}
	if len(o.logins.m) != 1 {
		t.Errorf("%d records after the others expired, want 1", len(o.logins.m))
	}
}

// TestPendingLoginsPerClient starts more logins from one client than it may hold open: the oldest ones go.
func TestPendingLoginsPerClient(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	o := newTestOIDC(&fakeFlow{}, c)
	var cookies []string
	for range maxLoginsPerClient + 2 {
		cookie, _, err := o.Start(context.Background(), userOrigin, userCallback, "")
		if err != nil {
			t.Fatal(err)
		}
		cookies = append(cookies, cookie.Reveal())
		c.advance(time.Second)
	}
	if len(o.logins.m) != maxLoginsPerClient {
		t.Fatalf("%d open logins of one client, want %d", len(o.logins.m), maxLoginsPerClient)
	}
	for i, cookie := range cookies {
		_, ok := o.logins.take(cookie, c.now())
		if want := i >= 2; ok != want {
			t.Errorf("login %d open: %v, want %v", i, ok, want)
		}
	}
}

// fakeProvider answers the discovery and key set requests of the oidc package by address.
type fakeProvider map[string]any

func (f fakeProvider) Get(_ context.Context, u string) (*http.Response, error) {
	doc, ok := f[u]
	if !ok {
		return nil, errors.New("no such address: " + u)
	}
	b, _ := json.Marshal(doc)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(b))}, nil
}

func (f fakeProvider) Do(*http.Request) (*http.Response, error) { return nil, errors.New("not used") }

// ecKey returns the JWK of a new P-256 public key (RFC 7518 section 6.2.1).
func ecKey(t *testing.T) map[string]any {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1", "x": enc(raw[1:33]), "y": enc(raw[33:])}
}

// TestOIDCTargets checks the origins that the clients to the provider may reach: the issuer for the discovery,
// then each origin of the endpoints once. Only the exact private host may be private and use the CA file.
func TestOIDCTargets(t *testing.T) {
	const issuer = "https://idp.corp.example:8443/realms/main"
	fake := fakeProvider{
		issuer + "/.well-known/openid-configuration": map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token",
			"jwks_uri": "https://keys.example.com/certs", "response_types_supported": []string{"code"},
			"code_challenge_methods_supported":      []string{"S256"},
			"id_token_signing_alg_values_supported": []string{"ES256"},
		},
		"https://keys.example.com/certs": map[string]any{"keys": []any{ecKey(t)}},
	}
	pool := x509.NewCertPool()
	var dials [][]upstream.Target
	dial := func(targets []upstream.Target) (oidc.HTTP, error) {
		dials = append(dials, targets)
		return fake, nil
	}
	s := OIDCSettings{Issuer: issuer, ClientID: "mirror", Scopes: []string{"openid"}, RoleClaim: "groups",
		RoleMap: testRoleMap, PrivateHost: "IDP.corp.example", RootCAs: pool}
	o, err := newOIDC(s, time.Now, dial)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := o.Start(context.Background(), userOrigin, userCallback, ""); err != nil {
		t.Fatal(err)
	}
	private := upstream.Target{Scheme: "https", Host: "idp.corp.example", Port: 8443, PrivateHost: true, RootCAs: pool}
	want := [][]upstream.Target{{private}, {{Scheme: "https", Host: "keys.example.com"}, private}}
	if !reflect.DeepEqual(dials, want) {
		t.Errorf("targets %+v, want %+v", dials, want)
	}
}

// TestNewOIDCRefuses checks the settings that NewOIDC refuses, and that good settings send no request.
func TestNewOIDCRefuses(t *testing.T) {
	good := OIDCSettings{Issuer: "https://idp.example.com/", ClientID: "mirror", Scopes: []string{"openid"},
		RoleClaim: "groups", RoleMap: testRoleMap}
	if _, err := NewOIDC(good, time.Now); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(s *OIDCSettings){
		"empty role map": func(s *OIDCSettings) { s.RoleMap = nil },
		"unknown role":   func(s *OIDCSettings) { s.RoleMap = map[string]Role{"g": "owner"} },
		"plain http":     func(s *OIDCSettings) { s.Issuer = "http://idp.example.com/" },
		"bad port":       func(s *OIDCSettings) { s.Issuer = "https://idp.example.com:0/" },
		"no client ID":   func(s *OIDCSettings) { s.ClientID = "" },
	}
	for name, mod := range cases {
		s := good
		mod(&s)
		if _, err := NewOIDC(s, time.Now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestCheckOIDCOnly checks that OIDC cannot be the only way in: with local accounts off it needs the break-glass
// admin.
func TestCheckOIDCOnly(t *testing.T) {
	f := newFixture(t)
	if err := f.m.CheckOIDCOnly(f.ctx, true); err != nil {
		t.Errorf("with local accounts: %v", err)
	}
	if err := f.m.CheckOIDCOnly(f.ctx, false); err == nil {
		t.Error("OIDC was allowed as the only way in without a break-glass admin")
	}
	if _, err := f.m.CreateBreakGlass(f.ctx, f.root); err != nil {
		t.Fatal(err)
	}
	if err := f.m.CheckOIDCOnly(f.ctx, false); err != nil {
		t.Errorf("with the break-glass admin: %v", err)
	}
}

// TestOIDCStage checks the fixed word that a log line names for each stage of a refused callback.
func TestOIDCStage(t *testing.T) {
	for want, err := range map[string]error{"callback": oidc.ErrCallback, "token": oidc.ErrToken,
		"id-token": oidc.ErrIDToken, "userinfo": oidc.ErrUserInfo, "other": errors.New("x")} {
		if got := OIDCStage(fmt.Errorf("%w: text of the provider", err)); got != want {
			t.Errorf("OIDCStage(%v) = %q, want %q", err, got, want)
		}
	}
}

// TestPendingLoginsPerPrefix checks that the open logins of one IPv6 /64 count as one client: a host cannot get
// past the limit with the many addresses of its prefix.
func TestPendingLoginsPerPrefix(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	o := newTestOIDC(&fakeFlow{}, c)
	base := netip.MustParseAddr("2001:db8::1")
	for i := range maxLoginsPerClient + 3 {
		from := Origin{Port: UserPort, Address: netip.AddrFrom16([16]byte(append(base.AsSlice()[:15], byte(i))))}
		if _, _, err := o.Start(context.Background(), from, userCallback, ""); err != nil {
			t.Fatal(err)
		}
	}
	if len(o.logins.m) != maxLoginsPerClient {
		t.Errorf("%d open logins of one /64, want %d", len(o.logins.m), maxLoginsPerClient)
	}
	if got := ClientKey(netip.MustParseAddr("::ffff:192.0.2.1")).String(); got != "192.0.2.1/32" {
		t.Errorf("ClientKey of a mapped address = %s", got)
	}
}
