// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// apiTest is an API on a database of its own, with a clock the test moves.
type apiTest struct {
	api   *API
	m     *auth.Manager
	st    *store.Store
	clock time.Time
	admin auth.Person
}

func (x *apiTest) now() time.Time { return x.clock }

func newAPITest(t *testing.T, withUser bool, edit func(*APIOptions)) *apiTest {
	t.Helper()
	st, _, _ := openStores(t)
	log, err := audit.New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	m, err := auth.NewManager(st, auth.DefaultSettings(), AuthAudit(log))
	if err != nil {
		t.Fatal(err)
	}
	x := &apiTest{m: m, st: st, clock: time.Date(2026, 12, 18, 14, 5, 0, 0, time.UTC)}
	opts := APIOptions{Store: st, Accounts: m, Audit: log, Settings: config.Defaults(), NodeID: "node-1",
		Version: "1.0.0", Ready: func() bool { return true }, CACertificate: []byte("pem"), Now: x.now,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if edit != nil {
		edit(&opts)
	}
	if x.api, err = NewAPI(opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = x.api.Close(context.Background()) })
	if withUser {
		id, err := m.CreateUser(context.Background(), operator("root"), auth.NewUser{Name: "alice",
			Role: auth.Admin, Password: "correct horse battery staple"})
		if err != nil {
			t.Fatal(err)
		}
		x.admin = auth.Person{ID: id, Name: "alice", Role: auth.Admin}
	}
	return x
}

// bearer returns credentials with the token on port.
func bearer(port APIPort, token string) Credentials {
	return Credentials{Port: port, Authorization: []string{"Bearer " + token}}
}

func codeOf(err error) string {
	var p *Problem
	if errors.As(err, &p) {
		return p.Code
	}
	return ""
}

func addrCtx(a string) context.Context {
	return WithClientAddress(context.Background(), netip.MustParseAddr(a))
}

func TestNewAPIRefuses(t *testing.T) {
	t.Parallel()
	x := newAPITest(t, false, nil)
	good := APIOptions{Store: x.st, Accounts: x.m, Audit: x.api.log, Settings: config.Defaults(), NodeID: "n"}
	for name, edit := range map[string]func(*APIOptions){
		"no store":     func(o *APIOptions) { o.Store = nil },
		"no accounts":  func(o *APIOptions) { o.Accounts = nil },
		"no audit":     func(o *APIOptions) { o.Audit = nil },
		"no settings":  func(o *APIOptions) { o.Settings = nil },
		"no node":      func(o *APIOptions) { o.NodeID = "" },
		"rate 0":       func(o *APIOptions) { o.Settings = &config.Settings{API: config.API{RateLimit: 0}} },
		"rate 1001":    func(o *APIOptions) { o.Settings = &config.Settings{API: config.API{RateLimit: 1001}} },
		"rate is used": nil,
	} {
		o := good
		if edit == nil {
			a, err := NewAPI(o)
			if err != nil || a.ready() || a.logger == nil || a.now().IsZero() {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		edit(&o)
		if _, err := NewAPI(o); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestAuthenticateChecks(t *testing.T) {
	t.Parallel()
	x := newAPITest(t, true, nil)
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "api", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	pull := issue(t, x.m, auth.TokenRequest{Kind: auth.PullToken, Name: "pull"})
	basic := "Basic " + b64("ci:"+tok)
	for name, c := range map[string]struct {
		cred Credentials
		want string
	}{
		"bearer":         {bearer(AdminAPIPort, tok), ""},
		"basic":          {Credentials{Port: AdminAPIPort, Authorization: []string{basic}}, ""},
		"no header":      {Credentials{Port: AdminAPIPort}, ProblemUnauthenticated},
		"two headers":    {Credentials{Port: AdminAPIPort, Authorization: []string{"Bearer a", "Bearer b"}}, ProblemUnauthenticated},
		"wrong token":    {bearer(AdminAPIPort, "mirror_api_wrong"), ProblemUnauthenticated},
		"pull token":     {bearer(AdminAPIPort, pull), ProblemUnauthenticated},
		"session cookie": {Credentials{Port: AdminAPIPort, Cookie: []string{"other=1", "__Host-mirror_admin=x"}}, ProblemSessionOnAPI},
		"after 4000 parts": {Credentials{Port: AdminAPIPort, Authorization: []string{basic},
			Cookie: []string{"mirror_admin=abc" + strings.Repeat(";", 4000)}}, ProblemSessionOnAPI},
		"part without a name": {Credentials{Port: AdminAPIPort, Authorization: []string{basic},
			Cookie: []string{"a=1; =x"}}, ProblemSessionOnAPI},
		"cookie header without a name": {Credentials{Port: AdminAPIPort, Authorization: []string{basic},
			Cookie: []string{";;; ", ""}}, ProblemSessionOnAPI},
		"other cookie": {Credentials{Port: AdminAPIPort, Authorization: []string{basic}, Cookie: []string{"a=1"}},
			""},
	} {
		who, err := x.api.Authenticate(addrCtx("192.0.2.1"), c.cred)
		if codeOf(err) != c.want || (c.want == "" && (err != nil || who.TokenID() == "")) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAuthenticateFailures(t *testing.T) {
	t.Parallel()
	x := newAPITest(t, false, nil)
	if _, err := x.api.Authenticate(addrCtx("192.0.2.1"), Credentials{}); codeOf(err) != ProblemSetupMode {
		t.Errorf("without a user: %v", err)
	}
	y := newAPITest(t, true, func(o *APIOptions) { o.Accounts = failingAccounts{} })
	if _, err := y.api.Authenticate(addrCtx("192.0.2.1"), bearer(UserAPIPort, "x")); codeOf(err) != ProblemAuthUnavailable {
		t.Errorf("a check that fails: %v", err)
	}
	z := newAPITest(t, true, nil)
	tok := issue(t, z.m, auth.TokenRequest{Kind: auth.APIToken, Name: "api", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	who, err := z.api.Authenticate(addrCtx("192.0.2.1"), bearer(AdminAPIPort, tok))
	if err != nil {
		t.Fatal(err)
	}
	if err := z.m.RevokeToken(context.Background(), operator("root"), who.TokenID()); err != nil {
		t.Fatal(err)
	}
	_, err = z.api.Authenticate(addrCtx("192.0.2.1"), bearer(AdminAPIPort, tok))
	if codeOf(err) != ProblemUnauthenticated || !strings.Contains(err.Error(), "revoked") {
		t.Errorf("a revoked token: %v", err)
	}
	w := newAPITest(t, false, nil)
	if err := w.st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.api.Public(addrCtx("192.0.2.1"), Credentials{}); codeOf(err) != ProblemAuthUnavailable {
		t.Errorf("a database that cannot be read: %v", err)
	}
}

type failingAccounts struct{}

func (failingAccounts) Authenticate(context.Context, string) (auth.Actor, error) {
	return auth.Actor{}, errors.New("database down")
}

// TestLockout locks an address after 10 failed credentials, and only failed ones count.
func TestLockout(t *testing.T) {
	t.Parallel()
	x := newAPITest(t, true, nil)
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "api", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	ctx := addrCtx("2001:db8::1")
	for range 20 {
		if _, err := x.api.Authenticate(ctx, Credentials{Port: AdminAPIPort}); codeOf(err) != ProblemUnauthenticated {
			t.Fatalf("no credential: %v", err)
		}
	}
	for i := range failLimit {
		if _, err := x.api.Authenticate(ctx, bearer(AdminAPIPort, "bad")); codeOf(err) != ProblemUnauthenticated {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	// Another address of the same /64 is locked too, also with a valid token and on a public route.
	other := addrCtx("2001:db8::2")
	_, err := x.api.Authenticate(other, bearer(AdminAPIPort, tok))
	var p *Problem
	if !errors.As(err, &p) || p.Code != ProblemRateLimited || p.RetryAfter != 300 {
		t.Fatalf("locked: %v", err)
	}
	if err := x.api.Public(other, Credentials{}); codeOf(err) != ProblemRateLimited {
		t.Errorf("a public route while locked: %v", err)
	}
	if _, err := x.api.Authenticate(addrCtx("2001:db8:1::1"), bearer(AdminAPIPort, tok)); err != nil {
		t.Errorf("another /64: %v", err)
	}
	x.clock = x.clock.Add(lockTime)
	if _, err := x.api.Authenticate(other, bearer(AdminAPIPort, tok)); err != nil {
		t.Errorf("after the lockout: %v", err)
	}
}

// TestLockoutCounts: a token that ended but whose secret is right does not count toward the lockout; a pull token
// on the API does. A request without a client address is refused before any count.
func TestLockoutCounts(t *testing.T) {
	t.Parallel()
	x := newAPITest(t, true, nil)
	req := auth.TokenRequest{Kind: auth.APIToken, Name: "api", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort}
	tok, ended := issue(t, x.m, req), issue(t, x.m, req)
	who, err := x.api.Authenticate(addrCtx("192.0.2.1"), bearer(AdminAPIPort, ended))
	if err != nil {
		t.Fatal(err)
	}
	if err := x.m.RevokeToken(context.Background(), operator("root"), who.TokenID()); err != nil {
		t.Fatal(err)
	}
	ctx := addrCtx("192.0.2.1")
	for range 2 * failLimit {
		if _, err := x.api.Authenticate(ctx, bearer(AdminAPIPort, ended)); codeOf(err) != ProblemUnauthenticated {
			t.Fatalf("the revoked token: %v", err)
		}
	}
	if _, err := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok)); err != nil {
		t.Fatalf("an ended token locked the address: %v", err)
	}
	pull := issue(t, x.m, auth.TokenRequest{Kind: auth.PullToken, Name: "pull"})
	for range failLimit {
		_, _ = x.api.Authenticate(ctx, bearer(AdminAPIPort, pull))
	}
	if _, err := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok)); codeOf(err) != ProblemRateLimited {
		t.Errorf("pull tokens on the API did not lock the address: %v", err)
	}
	if _, err := x.api.Authenticate(context.Background(), bearer(AdminAPIPort, tok)); codeOf(err) != ProblemUnauthenticated {
		t.Errorf("no client address: %v", err)
	}
	if len(x.api.lock.m) != 1 {
		t.Errorf("%d lockout entries", len(x.api.lock.m))
	}
}

func TestTokenRate(t *testing.T) {
	t.Parallel()
	x := newAPITest(t, true, func(o *APIOptions) { o.Settings.API.RateLimit = 1 })
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "api", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	ctx := addrCtx("192.0.2.1")
	heavy := bearer(AdminAPIPort, tok)
	heavy.Weight = burstFactor + 1
	if _, err := x.api.Authenticate(ctx, heavy); codeOf(err) != ProblemRateLimited {
		t.Errorf("a weight over the burst: %v", err)
	}
	for i := range burstFactor {
		if _, err := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok)); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	_, err := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok))
	var p *Problem
	if !errors.As(err, &p) || p.Code != ProblemRateLimited || p.RetryAfter != 1 {
		t.Errorf("over the burst: %v", err)
	}
	x.clock = x.clock.Add(time.Second)
	if _, err := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok)); err != nil {
		t.Errorf("after a second: %v", err)
	}
}

func TestRequire(t *testing.T) {
	t.Parallel()
	x := newAPITest(t, true, nil)
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "api", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	who, err := x.api.Authenticate(addrCtx("192.0.2.1"), bearer(AdminAPIPort, tok))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		who    APICaller
		scopes []string
		want   string
	}{
		"any token":       {who, nil, ""},
		"one of":          {who, []string{"audit.read", "status.read"}, ""},
		"missing":         {who, []string{"audit.read"}, ProblemForbidden},
		"unknown scope":   {who, []string{"made.up"}, ProblemForbidden},
		"no checked call": {APICaller{}, nil, ProblemForbidden},
	} {
		if err := x.api.Require(c.who, c.scopes...); codeOf(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMe(t *testing.T) {
	t.Parallel()
	x := newAPITest(t, true, nil)
	ctx := addrCtx("192.0.2.1")
	machine := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "ci", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	personal, err := x.m.CreateToken(context.Background(), auth.PersonActor(x.admin).From(auth.Origin{
		Port: auth.UserPort, Address: netip.MustParseAddr("192.0.2.1")}), auth.TokenRequest{
		Kind: auth.APIToken, Name: "laptop", Scopes: []auth.Scope{auth.PackagesRead}, Port: auth.UserPort})
	if err != nil {
		t.Fatal(err)
	}
	who, err := x.api.Authenticate(ctx, bearer(UserAPIPort, machine))
	if err != nil {
		t.Fatal(err)
	}
	me, err := x.api.Me(ctx, who)
	if err != nil || me.Token.Owner != nil || me.Role != "" || me.Token.State != TokenActive || me.Token.Name != "ci" {
		t.Errorf("machine token: %+v, %v", me, err)
	}
	who, err = x.api.Authenticate(ctx, bearer(UserAPIPort, personal.Secret.Reveal()))
	if err != nil {
		t.Fatal(err)
	}
	me, err = x.api.Me(ctx, who)
	if err != nil || me.Token.Owner == nil || me.Token.Owner.Name != "alice" || me.Role != "admin" {
		t.Errorf("personal token: %+v, %v", me, err)
	}
}

func TestMeFailures(t *testing.T) {
	t.Parallel()
	x := newAPITest(t, true, nil)
	ctx := addrCtx("192.0.2.1")
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "ci", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	who, err := x.api.Authenticate(ctx, bearer(UserAPIPort, tok))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.api.Me(ctx, APICaller{}); codeOf(err) != ProblemForbidden {
		t.Errorf("unchecked caller: %v", err)
	}
	if err := x.api.readFailed("the token", store.ErrNotFound); codeOf(err) != ProblemNotFound {
		t.Errorf("a row that is not there: %v", err)
	}
	if err := x.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.api.Me(ctx, who); codeOf(err) != ProblemInternal {
		t.Errorf("a database that cannot be read: %v", err)
	}
}

func TestViewTokenStates(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	live := store.Token{ExpiresAt: now.Add(time.Hour)}
	for want, tk := range map[string]store.Token{
		TokenActive:  live,
		TokenRotated: {ExpiresAt: now.Add(time.Hour), ReplacedBy: "b"},
		TokenExpired: {ExpiresAt: now, ReplacedBy: "b"},
		TokenRevoked: {ExpiresAt: now, RevokedAt: now},
	} {
		if got := ViewToken(tk, nil, now).State; got != want {
			t.Errorf("%+v: %s, want %s", tk, got, want)
		}
	}
}

func TestCACertificate(t *testing.T) {
	t.Parallel()
	x := newAPITest(t, true, nil)
	if pem, err := x.api.CACertificate(); err != nil || string(pem) != "pem" {
		t.Errorf("%q, %v", pem, err)
	}
	y := newAPITest(t, true, func(o *APIOptions) { o.CACertificate = nil })
	if _, err := y.api.CACertificate(); codeOf(err) != ProblemInternal {
		t.Errorf("without a certificate: %v", err)
	}
}

func TestStatus(t *testing.T) {
	t.Parallel()
	x := newAPITest(t, true, nil)
	ctx := addrCtx("192.0.2.1")
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "mon", Scopes: []auth.Scope{auth.StatusRead},
		Port: auth.AdminPort})
	other := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "other",
		Scopes: []auth.Scope{auth.AuditRead}, Port: auth.AdminPort})
	who, _ := x.api.Authenticate(ctx, bearer(AdminAPIPort, tok))
	nope, _ := x.api.Authenticate(ctx, bearer(AdminAPIPort, other))
	if _, err := x.api.Status(ctx, nope); codeOf(err) != ProblemForbidden {
		t.Errorf("without status.read: %v", err)
	}
	s, err := x.api.Status(ctx, who)
	if err != nil || s.Node != "node-1" || !s.Ready || len(s.Checks) != len(statusChecks) || s.Alerts == nil {
		t.Fatalf("%+v, %v", s, err)
	}
	for _, c := range s.Checks {
		if c.State != "off" || c.Message == "" {
			t.Errorf("check %+v", c)
		}
	}
	x.api.statusGate.enter(who.TokenID())
	x.api.statusGate.enter(who.TokenID())
	if _, err := x.api.Status(ctx, who); codeOf(err) != ProblemRateLimited {
		t.Errorf("two running: %v", err)
	}
	x.api.statusGate.leave(who.TokenID())
	x.api.statusGate.leave(who.TokenID())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := x.api.Status(canceled, who); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
	for range statusPerMinute - 3 {
		if _, err := x.api.Status(ctx, who); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := x.api.Status(ctx, who); codeOf(err) != ProblemRateLimited {
		t.Errorf("the 13th call in a minute: %v", err)
	}
}

// TestEntryFromTheUserPort: a change through the user port is recorded with that port.
func TestEntryFromTheUserPort(t *testing.T) {
	t.Parallel()
	x := newEntriesTest(t)
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "user", Port: auth.UserPort,
		Scopes: []auth.Scope{auth.PackagesBlock}})
	who, err := x.api.Authenticate(addrCtx("192.0.2.1"), bearer(UserAPIPort, tok))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.api.CreateEntry(addrCtx("192.0.2.1"), who, DenyList, entryBody(EntryRequest{Type: "npm",
		Package: "a", Reason: "r"})); err != nil {
		t.Fatal(err)
	}
	if e := x.lastKind(t); e.Port != "user" {
		t.Errorf("port %s", e.Port)
	}
}
