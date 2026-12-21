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
	return f.m.LoginOIDC(f.ctx, Origin{Port: port, Address: testAddr}, id, "")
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
		if _, _, err := f.m.LoginOIDC(f.ctx, tc.from, tc.id, ""); err == nil {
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
