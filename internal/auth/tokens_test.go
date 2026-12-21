// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

func TestCreateAndAuthenticate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	pull := f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken, Port: UserPort})
	a, err := f.m.Authenticate(f.ctx, pull.Secret.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := a.Person(); !ok || p.ID != dev.ID || a.Name() != "token:"+pull.ID || !TokenUsableOn(a, RepositoryPort) {
		t.Errorf("pull token actor = %+v", a)
	}
	if Allow(a, Pull, "npm-main") != nil || Allow(a, PackagesRead, "") == nil {
		t.Error("a pull token may pull and nothing else")
	}
	if !pull.ExpiresAt.Equal(f.clock.t.Add(90 * day)) {
		t.Errorf("default expiry %v, want 90 days", pull.ExpiresAt)
	}
}

func TestCreateMachineToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	admin := f.user(t, "admin", Admin)
	machine := f.token(t, PersonActor(admin), TokenRequest{Kind: APIToken, Machine: true, Name: "siem-export",
		Scopes: []Scope{StatusRead, AuditRead}, Lifetime: 30 * day})
	root := f.token(t, f.root, TokenRequest{Kind: PullToken, Machine: true})
	a, err := f.m.Authenticate(f.ctx, machine.Secret.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	c, _ := a.Token()
	if c.Owner != nil || !slices.Equal(c.Scopes, []Scope{AuditRead, StatusRead}) || c.Name != "siem-export" {
		t.Errorf("machine token = %+v", c)
	}
	if !machine.ExpiresAt.Equal(f.clock.t.Add(30 * day)) {
		t.Errorf("expiry %v, want 30 days", machine.ExpiresAt)
	}
	stored, err := f.st.Token(f.ctx, root.ID)
	if err != nil || stored.CreatedBy != "local:root" || stored.OwnerID != 0 {
		t.Errorf("token of the operator = %+v, %v", stored, err)
	}
}

func TestCreateTokenRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	reader := PersonActor(f.user(t, "reader", Reader))
	dev := PersonActor(f.user(t, "dev", Developer))
	sec := PersonActor(f.user(t, "sec", SecurityAdmin))
	admin := PersonActor(f.user(t, "admin", Admin))
	apiTok := f.token(t, admin, TokenRequest{Kind: APIToken, Port: AdminPort, Scopes: []Scope{StatusRead}})
	tokActor, err := f.m.Authenticate(f.ctx, apiTok.Secret.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		by   Actor
		req  TokenRequest
		want string
	}{
		{"reader pull token", reader, TokenRequest{Kind: PullToken}, "does not grant pull"},
		{"developer approves", dev, TokenRequest{Kind: APIToken, Port: AdminPort,
			Scopes: []Scope{ExemptionsApprove}}, "does not grant"},
		{"machine token by security admin", sec, TokenRequest{Kind: APIToken, Machine: true,
			Scopes: []Scope{StatusRead}}, "needs tokens.write"},
		{"token makes a token", tokActor, TokenRequest{Kind: APIToken, Machine: true,
			Scopes: []Scope{StatusRead}}, "needs tokens.write"},
		{"token makes a personal token", tokActor, TokenRequest{Kind: PullToken}, "after a login"},
		{"operator makes a personal token", f.root, TokenRequest{Kind: PullToken}, "after a login"},
		{"machine approves", admin, TokenRequest{Kind: APIToken, Machine: true,
			Scopes: []Scope{ExemptionsApprove}}, "cannot hold"},
		{"machine releases", f.root, TokenRequest{Kind: APIToken, Machine: true,
			Scopes: []Scope{PackagesRelease}}, "cannot hold"},
		{"personal token with users.write", admin, TokenRequest{Kind: APIToken, Port: AdminPort,
			Scopes: []Scope{UsersWrite}}, "cannot hold"},
		{"machine token with tokens.write", admin, TokenRequest{Kind: APIToken, Machine: true,
			Scopes: []Scope{TokensWrite}}, "cannot hold"},
		{"pull scope on API token", admin, TokenRequest{Kind: APIToken, Machine: true,
			Scopes: []Scope{Pull}}, "cannot hold"},
		{"API scope on pull token", admin, TokenRequest{Kind: PullToken, Machine: true,
			Scopes: []Scope{StatusRead}}, "cannot hold"},
		{"admin scope on the user port", sec, TokenRequest{Kind: APIToken, Port: UserPort,
			Scopes: []Scope{PackagesBlock}}, "admin port only"},
		{"API token without scopes", admin, TokenRequest{Kind: APIToken, Machine: true}, "at least one scope"},
		{"unknown scope", admin, TokenRequest{Kind: APIToken, Machine: true, Scopes: []Scope{"all"}},
			"unknown scope"},
		{"scope twice", admin, TokenRequest{Kind: APIToken, Machine: true,
			Scopes: []Scope{StatusRead, StatusRead}}, "twice"},
		{"unknown kind", admin, TokenRequest{Kind: "ssh", Machine: true}, "unknown kind"},
		{"bad name", admin, TokenRequest{Kind: PullToken, Machine: true, Name: "ci runner"}, "name"},
		{"over the maximum", admin, TokenRequest{Kind: PullToken, Machine: true, Lifetime: 366 * day},
			"not allowed"},
		{"negative lifetime", admin, TokenRequest{Kind: PullToken, Machine: true, Lifetime: -time.Hour},
			"not allowed"},
	} {
		if c.req.Name == "" {
			c.req.Name = "ci-runner-1"
		}
		_, err := f.m.CreateToken(f.ctx, c.by, c.req)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
	// A personal token with packages.read or exemptions.request may come from the user port.
	f.token(t, dev, TokenRequest{Kind: APIToken, Port: UserPort, Scopes: []Scope{PackagesRead, ExemptionsRequest}})
}

func TestAuthenticateRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	tk := f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken, Lifetime: day})
	raw := tk.Secret.Reveal()
	wrong := flipLast(raw)
	unknownID := strings.Replace(raw, tk.ID, "ffffffffffffffff", 1)
	otherKind := strings.Replace(raw, "mirror_pull_", "mirror_api_", 1)
	for _, c := range []struct{ name, raw string }{
		{"malformed", "Bearer x"},
		{"empty", ""},
		{"wrong secret", wrong},
		{"unknown id", unknownID},
		{"other kind", otherKind},
	} {
		if _, err := f.m.Authenticate(f.ctx, c.raw); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: %v, want ErrUnauthenticated", c.name, err)
		}
		var ended *EndedError
		if _, err := f.m.Authenticate(f.ctx, c.raw); errors.As(err, &ended) {
			t.Errorf("%s: the answer says the token ended", c.name)
		}
	}

	f.clock.advance(day)
	_, err := f.m.Authenticate(f.ctx, raw)
	var ended *EndedError
	if !errors.As(err, &ended) || ended.End != Expired || !errors.Is(err, ErrUnauthenticated) ||
		err.Error() != "token ci-runner-1 expired on 2026-12-02; create a new one" {
		t.Errorf("expired token: %v", err)
	}
	if _, err := f.m.Authenticate(f.ctx, wrong); errors.As(err, &ended) {
		t.Error("an expired token with a wrong secret says that it expired")
	}
}

func TestRevokeToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	other := PersonActor(f.user(t, "other", Developer))
	adminPerson := f.user(t, "admin", Admin)
	admin := PersonActor(adminPerson).From(Origin{Port: AdminPort})
	userPortAdmin := PersonActor(adminPerson).From(Origin{Port: UserPort})
	own := f.token(t, dev, TokenRequest{Kind: PullToken})
	byAdmin := f.token(t, dev, TokenRequest{Kind: PullToken, Name: "laptop"})
	machine := f.token(t, admin, TokenRequest{Kind: PullToken, Machine: true})

	for _, c := range []struct {
		name string
		by   Actor
		id   string
	}{
		{"another user", other, own.ID},
		{"developer on a machine token", dev, machine.ID},
		{"admin on the user port on a token of another owner", userPortAdmin, byAdmin.ID},
		{"admin on the user port on a machine token", userPortAdmin, machine.ID},
		{"admin without a port on a machine token", PersonActor(adminPerson), machine.ID},
	} {
		if err := f.m.RevokeToken(f.ctx, c.by, c.id); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: %v, want ErrForbidden", c.name, err)
		}
	}
	if err := f.m.RevokeToken(f.ctx, dev, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown token: %v", err)
	}
	for _, c := range []struct {
		by Actor
		tk IssuedToken
	}{{dev, own}, {admin, byAdmin}, {f.root, machine}} {
		if err := f.m.RevokeToken(f.ctx, c.by, c.tk.ID); err != nil {
			t.Fatalf("revoke %s by %s: %v", c.tk.Name, c.by.Name(), err)
		}
		_, err := f.m.Authenticate(f.ctx, c.tk.Secret.Reveal())
		var ended *EndedError
		if !errors.As(err, &ended) || ended.End != Revoked || !strings.Contains(err.Error(), "was revoked on 2026-12-01") {
			t.Errorf("revoked token %s: %v", c.tk.Name, err)
		}
	}
	if err := f.m.RevokeToken(f.ctx, dev, own.ID); !errors.Is(err, store.ErrRevoked) {
		t.Errorf("second revocation: %v", err)
	}
}

func TestRotateRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	adminPerson := f.user(t, "admin", Admin)
	admin := PersonActor(adminPerson).From(Origin{Port: AdminPort})
	personal := f.token(t, dev, TokenRequest{Kind: PullToken})
	machine := f.token(t, admin, TokenRequest{Kind: APIToken, Machine: true, Scopes: []Scope{StatusRead}})
	for _, c := range []struct {
		name string
		by   Actor
		id   string
		want error
	}{
		{"admin rotates a personal token", admin, personal.ID, ErrForbidden},
		{"admin on the user port rotates a machine token", PersonActor(adminPerson).From(Origin{Port: UserPort}),
			machine.ID, ErrForbidden},
		{"developer rotates a machine token", dev, machine.ID, ErrForbidden},
		{"unknown token", dev, "nope", store.ErrNotFound},
	} {
		if _, err := f.m.RotateToken(f.ctx, c.by, c.id); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// TestRotationWindow rotates a personal token: the old token works for 24 hours more, then it is refused, and the
// new one keeps working.
func TestRotationWindow(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	devPerson := f.user(t, "dev", Developer)
	dev, devID := PersonActor(devPerson), devPerson.ID
	personal := f.token(t, dev, TokenRequest{Kind: PullToken, Lifetime: 10 * day, Mirrors: []string{"npm-main"}})
	f.clock.advance(time.Hour)
	next, err := f.m.RotateToken(f.ctx, dev, personal.ID)
	if err != nil {
		t.Fatal(err)
	}
	checkSuccessor(t, f, personal, next, devID)
	if _, err := f.m.RotateToken(f.ctx, dev, personal.ID); err == nil {
		t.Error("a rotated token was rotated again")
	}
	f.clock.advance(24*time.Hour - time.Microsecond)
	for _, tk := range []IssuedToken{personal, next} {
		if _, err := f.m.Authenticate(f.ctx, tk.Secret.Reveal()); err != nil {
			t.Errorf("%s during the overlap: %v", tk.ID, err)
		}
	}
	f.clock.advance(time.Microsecond)
	var ended *EndedError
	if _, err := f.m.Authenticate(f.ctx, personal.Secret.Reveal()); !errors.As(err, &ended) || ended.End != Rotated ||
		!strings.Contains(err.Error(), "was rotated and stopped working on 2026-12-02") {
		t.Errorf("old token after the overlap: %v", err)
	}
	if _, err := f.m.Authenticate(f.ctx, next.Secret.Reveal()); err != nil {
		t.Errorf("new token after the overlap: %v", err)
	}
}

// checkSuccessor checks that next took over name, lifetime, and mirrors of personal, and names its creator by id.
func checkSuccessor(t *testing.T, f *fixture, personal, next IssuedToken, devID int64) {
	t.Helper()
	if next.Name != personal.Name || next.ID == personal.ID || !next.ExpiresAt.Equal(f.clock.t.Add(10*day)) {
		t.Errorf("successor = %+v", next)
	}
	stored, err := f.st.Token(f.ctx, next.ID)
	if err != nil || stored.RotatedFrom != personal.ID || stored.CreatedBy != fmt.Sprintf("user:%d", devID) ||
		!slices.Equal(stored.Mirrors, []string{"npm-main"}) {
		t.Errorf("stored successor = %+v, %v", stored, err)
	}
}

// TestRotateMachineToken: an admin and the operator rotate a machine token, and a revocation during the overlap
// stops the old one at once.
func TestRotateMachineToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	admin := PersonActor(f.user(t, "admin", Admin)).From(Origin{Port: AdminPort})
	machine := f.token(t, admin, TokenRequest{Kind: APIToken, Machine: true, Scopes: []Scope{StatusRead}})
	m2, err := f.m.RotateToken(f.ctx, admin, machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.m.RevokeToken(f.ctx, admin, machine.ID); err != nil {
		t.Fatalf("revoke during the overlap: %v", err)
	}
	var ended *EndedError
	if _, err := f.m.Authenticate(f.ctx, machine.Secret.Reveal()); !errors.As(err, &ended) || ended.End != Revoked {
		t.Errorf("old machine token revoked during the overlap: %v", err)
	}
	if _, err := f.m.RotateToken(f.ctx, f.root, m2.ID); err != nil {
		t.Errorf("operator rotates a machine token: %v", err)
	}
}

func TestRotateRefusedState(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	sec := f.user(t, "sec", SecurityAdmin)
	tk := f.token(t, PersonActor(sec), TokenRequest{Kind: APIToken, Port: AdminPort,
		Scopes: []Scope{PackagesBlock}, Lifetime: day})
	// The owner lost the role that grants the scope: a rotation would make a token with more than the role.
	if err := f.m.SetRole(f.ctx, f.root, sec.ID, Developer); err != nil {
		t.Fatal(err)
	}
	lowered := PersonActor(Person{ID: sec.ID, Name: sec.Name, Role: Developer})
	if _, err := f.m.RotateToken(f.ctx, lowered, tk.ID); !errors.Is(err, ErrForbidden) {
		t.Errorf("rotation beyond the role: %v", err)
	}
	a, err := f.m.Authenticate(f.ctx, tk.Secret.Reveal())
	if err != nil || Allow(a, PackagesBlock, "") == nil {
		t.Errorf("a personal token does more than its owner's role now: %v", err)
	}
	f.clock.advance(day)
	if _, err := f.m.RotateToken(f.ctx, lowered, tk.ID); err == nil ||
		!strings.Contains(err.Error(), "expired") {
		t.Errorf("rotation of an expired token: %v", err)
	}
}

// TestCompareOncePerCheck replaces the comparison and checks that every token check compares one hash of 32 bytes,
// whether the token is malformed, unknown, wrong, right, or expired, and that every login check compares one key
// of 32 bytes, also for an unknown user. No path returns before the comparison, so the time of the answer does not
// say which part failed.
func TestCompareOncePerCheck(t *testing.T) {
	f := newFixture(t)
	dev := f.user(t, "dev", Developer)
	tk := f.token(t, PersonActor(dev), TokenRequest{Kind: PullToken, Lifetime: day})
	raw := tk.Secret.Reveal()
	calls := countEqual(t)
	check := func(name string, fn func()) {
		t.Helper()
		*calls = nil
		fn()
		if len(*calls) != 2 || (*calls)[0] != 32 || (*calls)[1] != 32 {
			t.Errorf("%s: compared %v, want one comparison of 32 bytes", name, *calls)
		}
	}
	for _, c := range []struct{ name, raw string }{
		{"malformed token", "Bearer abc"},
		{"unknown token", strings.Replace(raw, tk.ID, "ffffffffffffffff", 1)},
		{"wrong secret", flipLast(raw)},
		{"right token", raw},
	} {
		check(c.name, func() { _, _ = f.m.Authenticate(f.ctx, c.raw) })
	}
	for _, c := range []struct{ name, user, pw string }{
		{"unknown user", "nobody", strongPassword},
		{"wrong password", "dev", "wrong password, long enough"},
		{"right password", "dev", strongPassword},
	} {
		check(c.name, func() { _, _ = f.login(UserPort, c.user, c.pw) })
	}
	f.clock.advance(day)
	check("expired token", func() { _, _ = f.m.Authenticate(f.ctx, raw) })
}

func TestParseScopesRefusesWhole(t *testing.T) {
	t.Parallel()
	if _, err := parseScopes("t", []string{"status.read", "status.write"}); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a token with an unknown scope: %v", err)
	}
	got, err := parseScopes("t", []string{"audit.read", "status.read"})
	if err != nil || !slices.Equal(got, []Scope{AuditRead, StatusRead}) {
		t.Errorf("parseScopes = %v, %v", got, err)
	}
}

// flipLast returns raw with another last hex digit.
func flipLast(raw string) string {
	const hexDigits = "0123456789abcdef"
	i := strings.IndexByte(hexDigits, raw[len(raw)-1])
	return raw[:len(raw)-1] + string(hexDigits[(i+1)%16])
}
