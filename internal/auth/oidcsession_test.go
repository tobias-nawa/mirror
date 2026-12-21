// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
)

const testIssuer = "https://idp.example.com/"

func identity(sub, preferred string, role Role) OIDCIdentity {
	return OIDCIdentity{Issuer: testIssuer, Subject: sub, PreferredUsername: preferred, Role: role}
}

// hashName is the name mirror makes for an identity whose preferred_username cannot be used.
func hashName(sub string) string {
	sum := sha256.Sum256([]byte(testIssuer + "\x00" + sub))
	return "oidc-" + hex.EncodeToString(sum[:])[:12]
}

func (f *fixture) oidcLogin(port Port, id OIDCIdentity) (Person, SessionID, error) {
	return f.m.LoginOIDC(f.ctx, Origin{Port: port, Address: testAddr}, id)
}

// kinds returns the kinds of the audit log entries of the current run, with the method note of a login.
func (f *fixture) kinds() []string {
	var out []string
	for _, r := range f.rec.records {
		k := r.Kind
		for _, n := range r.Notes {
			if n.Name == "method" || n.Name == "result" {
				k += " " + n.Value
			}
		}
		out = append(out, k)
	}
	return out
}

// TestLoginOIDCCreatesOnce logs in one identity twice: the first login creates the user with its preferred name,
// the second finds it by issuer and subject and does not rename it.
func TestLoginOIDCCreatesOnce(t *testing.T) {
	f := newFixture(t)
	f.rec.start(0)
	p, sid, err := f.oidcLogin(UserPort, identity("s1", "alice", Developer))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "alice" || p.Role != Developer {
		t.Errorf("person %+v", p)
	}
	if _, err := f.check(UserPort, sid); err != nil {
		t.Errorf("the session of the OIDC login: %v", err)
	}
	if want := []string{"user.create", "login oidc"}; !slices.Equal(f.kinds(), want) {
		t.Errorf("entries %v, want %v", f.kinds(), want)
	}
	again, _, err := f.oidcLogin(UserPort, identity("s1", "alice-new", Developer))
	if err != nil || again.ID != p.ID || again.Name != "alice" {
		t.Errorf("second login %+v, %v; want user %d named alice", again, err, p.ID)
	}
}

// TestLoginOIDCName checks the name of a new OIDC user: preferred_username only when it is a valid, free user name;
// a local user of that name is never taken over.
func TestLoginOIDCName(t *testing.T) {
	f := newFixture(t)
	local := f.user(t, "carol", Developer)
	cases := []struct{ sub, preferred, want string }{
		{"s1", "carol", hashName("s1")},
		{"s2", "CAROL", hashName("s2")},
		{"s3", "a b", hashName("s3")},
		{"s4", "break-glass", hashName("s4")},
		{"s5", "", hashName("s5")},
		{"s6", "dave", "dave"},
		{"s7", "oidc-0123456789ab", hashName("s7")},
		{"s8", "OIDC-x", hashName("s8")},
		{"s9", "System", hashName("s9")},
		{"s10", "mirror", hashName("s10")},
		{"s11", "admin", hashName("s11")},
		{"s12", "oidc", "oidc"},
	}
	for _, tc := range cases {
		p, _, err := f.oidcLogin(UserPort, identity(tc.sub, tc.preferred, Reader))
		if err != nil {
			t.Fatalf("%s: %v", tc.sub, err)
		}
		if p.Name != tc.want || p.ID == local.ID {
			t.Errorf("%s with %q: user %d %q, want a new user %q", tc.sub, tc.preferred, p.ID, p.Name, tc.want)
		}
	}
	// The prefix of the names that mirror makes is kept from local users too.
	if _, err := f.m.CreateUser(f.ctx, f.root, NewUser{Name: "Oidc-1", Role: Reader, Password: strongPassword}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a local user with the prefix oidc-: %v", err)
	}
}

// TestLoginOIDCRoleChange logs in with other groups: the role follows them, and the other sessions end.
func TestLoginOIDCRoleChange(t *testing.T) {
	f := newFixture(t)
	_, first, err := f.oidcLogin(UserPort, identity("s1", "erin", Developer))
	if err != nil {
		t.Fatal(err)
	}
	f.rec.start(0)
	p, second, err := f.oidcLogin(AdminPort, identity("s1", "erin", Admin))
	if err != nil || p.Role != Admin {
		t.Fatalf("person %+v, %v", p, err)
	}
	if _, err := f.check(UserPort, first); err == nil {
		t.Error("the session from before the role change still works")
	}
	if _, err := f.check(AdminPort, second); err != nil {
		t.Errorf("the new session: %v", err)
	}
	if want := []string{"user.change", "login oidc"}; !slices.Equal(f.kinds(), want) {
		t.Errorf("entries %v, want %v", f.kinds(), want)
	}
}

// TestLoginOIDCRefuses checks the logins that LoginOIDC refuses.
func TestLoginOIDCRefuses(t *testing.T) {
	f := newFixture(t)
	dev, _, err := f.oidcLogin(UserPort, identity("s1", "frank", Developer))
	if err != nil {
		t.Fatal(err)
	}
	f.rec.start(0)
	if _, _, err := f.oidcLogin(AdminPort, identity("s1", "frank", Developer)); !errors.Is(err, ErrNoAdminRole) {
		t.Errorf("developer on the admin port: %v", err)
	}
	if err := f.m.SetDisabled(f.ctx, f.root, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.oidcLogin(UserPort, identity("s1", "frank", Developer)); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("disabled user: %v", err)
	}
	want := []string{"login.fail oidc no-admin-role", "user.disable", "login.fail oidc disabled"}
	if !slices.Equal(f.kinds(), want) {
		t.Errorf("entries %v, want %v", f.kinds(), want)
	}
	bad := []struct {
		name string
		from Origin
		id   OIDCIdentity
	}{
		{"repository port", Origin{Port: RepositoryPort, Address: testAddr}, identity("s2", "", Reader)},
		{"no address", Origin{Port: UserPort}, identity("s2", "", Reader)},
		{"unknown role", Origin{Port: UserPort, Address: testAddr}, identity("s2", "", "owner")},
		{"no subject", Origin{Port: UserPort, Address: testAddr}, identity("", "", Reader)},
	}
	for _, tc := range bad {
		if _, _, err := f.m.LoginOIDC(f.ctx, tc.from, tc.id); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

// TestRecordOIDCFail checks the entry of an OIDC login that failed before mirror knew the person.
func TestRecordOIDCFail(t *testing.T) {
	f := newFixture(t)
	f.rec.start(0)
	if err := f.m.RecordOIDCFail(f.ctx, Origin{Port: UserPort, Address: testAddr}, "oidc-expired"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"login.fail oidc oidc-expired"}; !slices.Equal(f.kinds(), want) {
		t.Errorf("entries %v, want %v", f.kinds(), want)
	}
	f.rec.start(1)
	if err := f.m.RecordOIDCFail(f.ctx, Origin{Port: UserPort, Address: testAddr}, "oidc-expired"); err == nil {
		t.Error("an entry that cannot be written was not reported")
	}
}

// TestLoginOIDCDemotes checks that a refused login of a known user still stores what the provider says: a role
// without the admin port is stored, then refused there, and no mapped group disables the user, which ends its
// sessions and tokens. A new identity is not created for a refused login.
func TestLoginOIDCDemotes(t *testing.T) {
	f := newFixture(t)
	p, sid, err := f.oidcLogin(AdminPort, identity("s1", "gina", Admin))
	if err != nil {
		t.Fatal(err)
	}
	f.rec.start(0)
	if _, _, err := f.oidcLogin(AdminPort, identity("s1", "gina", Developer)); !errors.Is(err, ErrNoAdminRole) {
		t.Fatalf("developer on the admin port: %v", err)
	}
	if u, err := f.st.User(f.ctx, p.ID); err != nil || u.Role != string(Developer) {
		t.Errorf("stored role %q, %v; want developer", u.Role, err)
	}
	if _, err := f.check(AdminPort, sid); err == nil {
		t.Error("the admin session works after the role was lowered")
	}
	if _, _, err := f.oidcLogin(UserPort, identity("s1", "gina", "")); !errors.Is(err, ErrNoRole) {
		t.Fatalf("no mapped group: %v", err)
	}
	if u, err := f.st.User(f.ctx, p.ID); err != nil || !u.Disabled {
		t.Errorf("the user without a role is not disabled: %+v, %v", u, err)
	}
	if _, _, err := f.oidcLogin(UserPort, identity("s1", "gina", Developer)); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a disabled user logs in again: %v", err)
	}
	want := []string{"user.change", "login.fail oidc no-admin-role", "user.disable", "login.fail oidc no-role",
		"login.fail oidc disabled"}
	if !slices.Equal(f.kinds(), want) {
		t.Errorf("entries %v, want %v", f.kinds(), want)
	}
	f.rec.start(0)
	for _, tc := range []struct {
		port Port
		role Role
		err  error
	}{{UserPort, "", ErrNoRole}, {AdminPort, Reader, ErrNoAdminRole}} {
		if _, _, err := f.oidcLogin(tc.port, identity("new", "hank", tc.role)); !errors.Is(err, tc.err) {
			t.Errorf("a new identity with role %q: %v", tc.role, err)
		}
	}
	if _, err := f.st.UserByName(f.ctx, "hank"); err == nil {
		t.Error("a refused first login created the user")
	}
	if want := []string{"login.fail oidc no-role", "login.fail oidc no-admin-role"}; !slices.Equal(f.kinds(), want) {
		t.Errorf("entries %v, want %v", f.kinds(), want)
	}
}

// TestOIDCNameRace checks that a first login whose preferred name another user took after the check falls back to
// the name made from the identity, and that a second first login of one identity finds the user.
func TestOIDCNameRace(t *testing.T) {
	f := newFixture(t)
	if _, err := f.m.CreateUser(f.ctx, f.root, NewUser{Name: "ivy", Role: Reader, Password: strongPassword}); err != nil {
		t.Fatal(err)
	}
	from := Origin{Port: UserPort, Address: testAddr}
	id := identity("s9", "ivy", Developer)
	u, err := f.m.firstOIDCLogin(f.ctx, from, id, "ivy")
	if err != nil || u.Name != hashName("s9") {
		t.Fatalf("user %+v, %v; want the name %s", u, err, hashName("s9"))
	}
	again, err := f.m.firstOIDCLogin(f.ctx, from, id, "ivy")
	if err != nil || again.ID != u.ID {
		t.Errorf("the second first login: %+v, %v", again, err)
	}
	id.Role = Admin
	if _, err := f.m.firstOIDCLogin(f.ctx, from, id, "ivy"); err == nil {
		t.Error("a second first login with another role took the user of the first")
	}
}
