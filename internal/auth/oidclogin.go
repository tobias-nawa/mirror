// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth/oidc"
	"github.com/tobias-nawa/mirror/internal/store"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

// The limits of an OIDC login (docs/concepts/05-roles-and-auth.md, "OIDC login").
const (
	// oidcLoginLife is the lifetime of the login cookie and of the record it names.
	oidcLoginLife = 10 * time.Minute
	// maxPendingLogins bounds the records kept in memory. Anyone can start a login, so without a bound a flood of
	// starts would grow the memory of mirror; 10000 is far above the logins of a team in 10 minutes.
	maxPendingLogins = 10000
	// maxLoginsPerClient bounds the open records of one client address. A person needs one, a few with several
	// tabs; 10 keeps a client that starts logins in a loop to 10 records, so filling the table takes 1000 addresses.
	maxLoginsPerClient = 10
	// oidcMaxBytes is the largest answer of the provider: the token response, which the oidc package limits to
	// 256 KiB, is the largest document it reads.
	oidcMaxBytes = 256 << 10
	// oidcTimeout bounds one request to the provider, and oidcConnectTimeout each step of its connection. A person
	// waits in the browser for the answer.
	oidcTimeout        = 30 * time.Second
	oidcConnectTimeout = 10 * time.Second
)

// ErrNoRole is the refusal of an OIDC login whose groups map to no role. There is no default role.
var ErrNoRole = fmt.Errorf("%w: no role for this account; ask an admin to map one of your groups", ErrForbidden)

// ErrOIDCLogin is the refusal of a callback without a valid login record: no cookie, an expired one, one already
// used, or one of another port.
var ErrOIDCLogin = fmt.Errorf("%w: the OIDC login expired or was used; start it again", ErrUnauthenticated)

// OIDCCookie is the value of the login cookie of an open OIDC login. It prints as a placeholder, never its value.
type OIDCCookie = oidc.Secret

// ErrOIDCProviderDown is the refusal of an OIDC login while the provider does not answer.
var ErrOIDCProviderDown = oidc.ErrProviderDown

// OIDCStage names the stage of a refused OIDC callback with a fixed word, for a log line that must not hold the
// text of the error: it can hold what the provider sent.
func OIDCStage(err error) string {
	for _, s := range []struct {
		err  error
		name string
	}{{oidc.ErrCallback, "callback"}, {oidc.ErrToken, "token"}, {oidc.ErrIDToken, "id-token"},
		{oidc.ErrUserInfo, "userinfo"}} {
		if errors.Is(err, s.err) {
			return s.name
		}
	}
	return "other"
}

// ErrTooManyLogins refuses a start while maxPendingLogins records are open.
var ErrTooManyLogins = errors.New("too many OIDC logins are open; try again in a few minutes")

// OIDCSettings are the keys under [oidc] that the login reads. The caller resolves the client secret and reads the
// CA file.
type OIDCSettings struct {
	Issuer       string
	ClientID     string
	ClientSecret oidc.Secret
	Scopes       []string
	// RoleClaim is oidc.role_claim, the claim that lists the groups.
	RoleClaim string
	// RoleMap is oidc.role_map: group name to role.
	RoleMap map[string]Role
	// PrivateHost is oidc.private_host, the one host of the provider that may be on a private address.
	PrivateHost string
	// RootCAs is read from oidc.ca_file; only PrivateHost is checked against it.
	RootCAs *x509.CertPool
}

// OIDCIdentity is the person an OIDC login names, with the role its groups map to.
type OIDCIdentity struct {
	// Issuer and Subject together are the identity (OpenID Connect Core 1.0, section 5.7).
	Issuer  string
	Subject string
	// Email and Name are for display only; PreferredUsername may become the user name at the first login.
	Email             string
	Name              string
	PreferredUsername string
	Role              Role
	// Next is the local path that the login started from, which the browser goes back to.
	Next string
}

// flow is the protocol part of a login; *oidc.Client implements it.
type flow interface {
	Begin(ctx context.Context, redirectURI string) (oidc.Login, string, error)
	Finish(ctx context.Context, rawQuery string, l oidc.Login, redirectURI string) (*oidc.User, error)
}

// OIDC runs the OIDC logins of both web UIs. It keeps each open login on the server until its callback.
//
// TODO(#96): the callback routes of the user and admin ports call Start and Callback, find or create the user by
// issuer and subject, and start a session.
type OIDC struct {
	flow    flow
	roleMap map[string]Role
	now     func() time.Time
	logins  pendingLogins
}

// NewOIDC returns the OIDC login for s. It sends no request: the provider is discovered at the first login, so
// mirror starts while the provider is down.
func NewOIDC(s OIDCSettings, now func() time.Time) (*OIDC, error) {
	return newOIDC(s, now, dialUpstream)
}

// dialer builds the client that reaches the targets; tests replace it, because the client of internal/upstream
// refuses the loopback address of a test server.
type dialer func(targets []upstream.Target) (oidc.HTTP, error)

func dialUpstream(targets []upstream.Target) (oidc.HTTP, error) {
	return upstream.New(upstream.Options{
		Targets:               targets,
		MaxBytes:              oidcMaxBytes,
		DialTimeout:           oidcConnectTimeout,
		TLSHandshakeTimeout:   oidcConnectTimeout,
		ResponseHeaderTimeout: oidcConnectTimeout,
		RequestTimeout:        oidcTimeout,
		// No redirect: the discovery document names every address, and a redirect of the token request would
		// carry the code.
		MaxRedirects: 0,
	})
}

func newOIDC(s OIDCSettings, now func() time.Time, dial dialer) (*OIDC, error) {
	if len(s.RoleMap) == 0 {
		return nil, errors.New("oidc.role_map is empty: map at least one group to a role")
	}
	for group, r := range s.RoleMap {
		if r.rank() < 0 {
			return nil, fmt.Errorf("oidc.role_map maps %q to the unknown role %q", group, r)
		}
	}
	discovery, err := dialProvider(s, dial, s.Issuer)
	if err != nil {
		return nil, err
	}
	c, err := oidc.NewClient(oidc.Options{
		Config:       oidc.Config{Issuer: s.Issuer, ClientID: s.ClientID, Scopes: s.Scopes, GroupsClaim: s.RoleClaim},
		ClientSecret: s.ClientSecret,
		Discovery:    discovery,
		Endpoints: func(p *oidc.Provider) (oidc.HTTP, error) {
			return dialProvider(s, dial, p.JWKSURI(), p.TokenEndpoint(), p.UserInfoEndpoint())
		},
		Now: now,
	})
	if err != nil {
		return nil, err
	}
	return &OIDC{flow: c, roleMap: s.RoleMap, now: now, logins: pendingLogins{m: map[[32]byte]pendingLogin{}}}, nil
}

// dialProvider builds a client for the origins of the addresses. Only the exact host oidc.private_host may be on a
// private address and use the CA of oidc.ca_file (decision 0029); every other host needs a public address and the
// system roots.
func dialProvider(s OIDCSettings, dial dialer, addresses ...string) (oidc.HTTP, error) {
	var targets []upstream.Target
	seen := map[string]bool{}
	for _, a := range addresses {
		if a == "" {
			continue
		}
		t, err := providerTarget(s, a)
		if err != nil {
			return nil, err
		}
		// Port 0 is 443 to upstream: "idp" and "idp:443" are one origin, which upstream refuses to be named twice.
		port := t.Port
		if port == 0 {
			port = 443
		}
		key := net.JoinHostPort(t.Host, strconv.Itoa(int(port)))
		if !seen[key] {
			seen[key] = true
			targets = append(targets, t)
		}
	}
	return dial(targets)
}

func providerTarget(s OIDCSettings, address string) (upstream.Target, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return upstream.Target{}, errors.New("oidc: an address of the provider is not an https address with a host")
	}
	t := upstream.Target{Scheme: "https", Host: strings.ToLower(u.Hostname())}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return upstream.Target{}, errors.New("oidc: an address of the provider has a port that is no port number")
		}
		t.Port = uint16(n)
	}
	if s.PrivateHost != "" && t.Host == strings.ToLower(s.PrivateHost) {
		t.PrivateHost, t.RootCAs = true, s.RootCAs
	}
	return t, nil
}

// Start begins an OIDC login on from.Port, the user or the admin port, for the client at from.Address. callback is
// the fixed callback address of that port, built from its configured public address and never from a request. It
// returns the value of the login cookie and the address to send the browser to. next is the local path to go back
// to after the login. Room for the record is made before the provider is asked, so a full table costs the provider
// nothing.
func (o *OIDC) Start(ctx context.Context, from Origin, callback, next string) (oidc.Secret, string, error) {
	if from.Port != UserPort && from.Port != AdminPort {
		return oidc.Secret{}, "", fmt.Errorf("oidc: no OIDC login on the %s port", from.Port)
	}
	if err := o.logins.room(ClientKey(from.Address), o.now()); err != nil {
		return oidc.Secret{}, "", err
	}
	l, authURL, err := o.flow.Begin(ctx, callback)
	if err != nil {
		return oidc.Secret{}, "", err
	}
	// rand.Text holds 128 random bits from crypto/rand.
	id := oidc.NewSecret(rand.Text())
	rec := pendingLogin{login: l, port: from.Port, client: ClientKey(from.Address), callback: callback, next: next,
		expires: o.now().Add(oidcLoginLife)}
	if err := o.logins.add(id.Reveal(), rec, o.now()); err != nil {
		return oidc.Secret{}, "", err
	}
	return id, authURL, nil
}

// Callback ends the login that the login cookie names, on the port and with the callback address where it
// started. The record is removed first, so a callback is used once whatever its result. A callback without such a
// login is ErrOIDCLogin. It returns the person and the role their groups map to, empty when no group maps to one;
// LoginOIDC refuses that and a role without the admin port, after it stored the role of a known user.
func (o *OIDC) Callback(ctx context.Context, port Port, cookie, callback, rawQuery string) (OIDCIdentity, error) {
	rec, ok := o.logins.take(cookie, o.now())
	if !ok || rec.port != port || rec.callback != callback {
		return OIDCIdentity{}, ErrOIDCLogin
	}
	u, err := o.flow.Finish(ctx, rawQuery, rec.login, rec.callback)
	if err != nil {
		return OIDCIdentity{}, err
	}
	// No mapped group leaves the role empty: ErrNoRole is the only error of RoleForGroups.
	role, _ := RoleForGroups(o.roleMap, u.Groups)
	return OIDCIdentity{Issuer: u.Issuer, Subject: u.Subject, Email: u.Email, Name: u.Name,
		PreferredUsername: u.PreferredUsername, Role: role, Next: rec.next}, nil
}

// RoleForGroups returns the highest role that a group of groups maps to, or ErrNoRole when none maps to one
// (docs/concepts/05-roles-and-auth.md, "Several groups match", "No group matches").
func RoleForGroups(roleMap map[string]Role, groups []string) (Role, error) {
	best := Role("")
	for _, g := range groups {
		if r, ok := roleMap[g]; ok && r.rank() > best.rank() {
			best = r
		}
	}
	if best.rank() < 0 {
		return "", ErrNoRole
	}
	return best, nil
}

// CheckOIDCOnly refuses to turn OIDC on while it would be the only way in: local accounts are off and no
// break-glass admin exists (docs/concepts/05-roles-and-auth.md, "Break-glass admin"). A provider that is down or
// set up wrong would then lock every admin out.
func (m *Manager) CheckOIDCOnly(ctx context.Context, localAccounts bool) error {
	if localAccounts {
		return nil
	}
	u, err := m.st.UserByName(ctx, breakGlassName)
	switch {
	case err == nil && u.Kind == store.UserBreakGlass && !u.Disabled:
		return nil
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return err
	}
	return errors.New("OIDC would be the only way in: create the break-glass admin first, or turn on " +
		"auth.local_accounts")
}

// ClientKey is the client that the limits of failed and open logins count: an IPv4 address, or the /64 prefix of
// an IPv6 address, because one host can use every address of its prefix (docs/concepts/08-api.md, "Limits").
func ClientKey(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	bits := 32
	if addr.Is6() {
		bits = 64
	}
	p, _ := addr.Prefix(bits)
	return p
}

// pendingLogin is one open login.
type pendingLogin struct {
	login    oidc.Login
	port     Port
	client   netip.Prefix
	callback string
	next     string
	expires  time.Time
}

// pendingLogins holds the open logins by the SHA-256 of their cookie, so the memory holds no cookie value.
type pendingLogins struct {
	mu sync.Mutex
	m  map[[32]byte]pendingLogin
}

// room makes room for one more login of client, see makeRoom.
func (p *pendingLogins) room(client netip.Prefix, now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.makeRoom(client, now)
}

// makeRoom makes room for one more record of client. A client with maxLoginsPerClient open records, or any client
// while the table is full, pushes out its own oldest record, so one client address cannot fill the table; the
// expired records go first. The caller holds p.mu.
func (p *pendingLogins) makeRoom(client netip.Prefix, now time.Time) error {
	var oldest [32]byte
	var oldestAt time.Time
	own := 0
	for k, r := range p.m {
		switch {
		case !now.Before(r.expires):
			delete(p.m, k)
		case r.client == client:
			own++
			if oldestAt.IsZero() || r.expires.Before(oldestAt) {
				oldest, oldestAt = k, r.expires
			}
		}
	}
	if own > 0 && (own >= maxLoginsPerClient || len(p.m) >= maxPendingLogins) {
		delete(p.m, oldest)
	}
	if len(p.m) >= maxPendingLogins {
		return ErrTooManyLogins
	}
	return nil
}

func (p *pendingLogins) add(cookie string, rec pendingLogin, now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.makeRoom(rec.client, now); err != nil {
		return err
	}
	p.m[sha256.Sum256([]byte(cookie))] = rec
	return nil
}

// take removes the login of cookie and returns it, unless it has expired.
func (p *pendingLogins) take(cookie string, now time.Time) (pendingLogin, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := sha256.Sum256([]byte(cookie))
	rec, ok := p.m[k]
	delete(p.m, k)
	return rec, ok && now.Before(rec.expires)
}
