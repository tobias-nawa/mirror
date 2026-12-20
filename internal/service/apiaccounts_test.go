// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/auth"
)

// accountsTest is an API with three users, a machine token, and a personal token, and a caller that has users.read,
// tokens.read, and audit.read.
type accountsTest struct {
	*apiTest
	who      APICaller
	personal string
}

func newAccountsTest(t *testing.T) *accountsTest {
	t.Helper()
	x := newAPITest(t, true, nil)
	ctx := context.Background()
	for _, u := range []auth.NewUser{{Name: "Bob", Role: auth.Reader, Password: "correct horse battery staple"},
		{Name: "carol", Role: auth.Developer, Password: "correct horse battery staple"}} {
		if _, err := x.m.CreateUser(ctx, operator("root"), u); err != nil {
			t.Fatal(err)
		}
	}
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "reader", Port: auth.AdminPort,
		Scopes: []auth.Scope{auth.UsersRead, auth.TokensRead, auth.AuditRead}})
	personal, err := x.m.CreateToken(ctx, auth.PersonActor(x.admin).From(auth.Origin{Port: auth.UserPort,
		Address: netip.MustParseAddr("192.0.2.1")}), auth.TokenRequest{Kind: auth.PullToken, Name: "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	who, err := x.api.Authenticate(addrCtx("192.0.2.1"), bearer(AdminAPIPort, tok))
	if err != nil {
		t.Fatal(err)
	}
	return &accountsTest{apiTest: x, who: who, personal: personal.ID}
}

func query(t *testing.T, raw string, known []string) Query {
	t.Helper()
	q, err := ParseQuery(raw, known...)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func userNames(p Page[UserView]) string {
	var out []string
	for _, u := range p.Items {
		out = append(out, u.Name)
	}
	return strings.Join(out, ",")
}

func TestListUsers(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	for raw, want := range map[string]string{
		"":                         "alice,Bob,carol",
		"sort=-name":               "carol,Bob,alice",
		"sort=-created_at":         "carol,Bob,alice",
		"role=admin":               "alice",
		"prefix=b":                 "Bob",
		"state=disabled":           "",
		"kind=local&state=enabled": "alice,Bob,carol",
	} {
		p, err := x.api.ListUsers(ctx, x.who, query(t, raw, UserListParams))
		if err != nil || userNames(p) != want {
			t.Errorf("%q: %s, %v", raw, userNames(p), err)
		}
	}
	p, err := x.api.ListUsers(ctx, x.who, query(t, "limit=2", UserListParams))
	if err != nil || p.Next == "" || len(p.Items) != 2 {
		t.Fatalf("first page: %+v, %v", p, err)
	}
	p, err = x.api.ListUsers(ctx, x.who, query(t, "limit=2&cursor="+p.Next, UserListParams))
	if err != nil || userNames(p) != "carol" || p.Next != "" {
		t.Errorf("second page: %s, %v", userNames(p), err)
	}
	if u := p.Items[0]; u.Role != "developer" || u.State != UserEnabled || u.Sessions != 0 || u.CreatedAt.IsZero() {
		t.Errorf("user %+v", u)
	}
}

func TestListUsersRefuses(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	for _, raw := range []string{"role=root", "state=x", "kind=x", "sort=x", "prefix=" + strings.Repeat("a", 301)} {
		if _, err := x.api.ListUsers(ctx, x.who, query(t, raw, UserListParams)); codeOf(err) != ProblemInvalidRequest {
			t.Errorf("%.20q: %v", raw, err)
		}
	}
}

func TestGetUser(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	id := strconv.FormatInt(x.admin.ID, 10)
	if u, err := x.api.GetUser(ctx, x.who, id); err != nil || u.Name != "alice" || u.Role != "admin" {
		t.Errorf("%+v, %v", u, err)
	}
	bob, err := x.st.UserByName(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := x.m.SetDisabled(ctx, operator("root"), bob.ID, true); err != nil {
		t.Fatal(err)
	}
	if u, err := x.api.GetUser(ctx, x.who, strconv.FormatInt(bob.ID, 10)); err != nil || u.State != UserDisabled {
		t.Errorf("a disabled user: %+v, %v", u, err)
	}
	for raw, want := range map[string]string{"0": ProblemInvalidRequest, "01": ProblemInvalidRequest,
		"x": ProblemInvalidRequest, "999": ProblemNotFound} {
		if _, err := x.api.GetUser(ctx, x.who, raw); codeOf(err) != want {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func tokenNames(p Page[TokenView]) string {
	var out []string
	for _, v := range p.Items {
		out = append(out, v.Name)
	}
	return strings.Join(out, ",")
}

func TestListTokens(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	owner := strconv.FormatInt(x.admin.ID, 10)
	for raw, want := range map[string]string{
		"sort=name":                     "laptop,reader",
		"sort=-name":                    "reader,laptop",
		"sort=created_at":               "reader,laptop",
		"kind=pull":                     "laptop",
		"machine=true":                  "reader",
		"machine=false&owner=" + owner:  "laptop",
		"owner=999":                     "",
		"state=active&sort=-expires_at": tokenOrderByExpiry(t, x),
		"state=revoked":                 "",
	} {
		p, err := x.api.ListTokens(ctx, x.who, query(t, raw, TokenListParams))
		if err != nil || tokenNames(p) != want {
			t.Errorf("%q: %s, %v", raw, tokenNames(p), err)
		}
	}
	p, _ := x.api.ListTokens(ctx, x.who, query(t, "kind=pull", TokenListParams))
	if v := p.Items[0]; v.Owner == nil || v.Owner.Name != "alice" || v.State != TokenActive {
		t.Errorf("personal token %+v", v)
	}
	for _, raw := range []string{"kind=x", "state=x", "sort=x", "owner=0", "machine=yes"} {
		if _, err := x.api.ListTokens(ctx, x.who, query(t, raw, TokenListParams)); codeOf(err) != ProblemInvalidRequest {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

// tokenOrderByExpiry returns the names of the two tokens, the one that expires last first.
func tokenOrderByExpiry(t *testing.T, x *accountsTest) string {
	t.Helper()
	ts, err := x.st.Tokens(context.Background())
	if err != nil || len(ts) != 2 {
		t.Fatalf("%v, %v", ts, err)
	}
	if ts[0].ExpiresAt.Before(ts[1].ExpiresAt) || ts[0].ExpiresAt.Equal(ts[1].ExpiresAt) && ts[0].ID < ts[1].ID {
		ts[0], ts[1] = ts[1], ts[0]
	}
	return ts[0].Name + "," + ts[1].Name
}

func TestGetToken(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	if v, err := x.api.GetToken(ctx, x.who, x.personal); err != nil || v.Name != "laptop" || v.Owner == nil {
		t.Errorf("%+v, %v", v, err)
	}
	for raw, want := range map[string]string{"x": ProblemInvalidRequest, strings.Repeat("A", 16): ProblemInvalidRequest,
		strings.Repeat("0", 16): ProblemNotFound} {
		if _, err := x.api.GetToken(ctx, x.who, raw); codeOf(err) != want {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

// TestAccountReadsRefuse checks the scopes and a database that cannot be read.
func TestAccountReadsRefuse(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	q := query(t, "", nil)
	id := strconv.FormatInt(x.admin.ID, 10)
	none := APICaller{}
	for name, err := range map[string]error{
		"ListUsers":  second(x.api.ListUsers(ctx, none, q)),
		"GetUser":    second(x.api.GetUser(ctx, none, id)),
		"ListTokens": second(x.api.ListTokens(ctx, none, q)),
		"GetToken":   second(x.api.GetToken(ctx, none, x.personal)),
	} {
		if codeOf(err) != ProblemForbidden {
			t.Errorf("%s without a scope: %v", name, err)
		}
	}
	if err := x.st.Close(); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"ListUsers":  second(x.api.ListUsers(ctx, x.who, q)),
		"GetUser":    second(x.api.GetUser(ctx, x.who, id)),
		"ListTokens": second(x.api.ListTokens(ctx, x.who, q)),
		"GetToken":   second(x.api.GetToken(ctx, x.who, x.personal)),
	} {
		if codeOf(err) != ProblemInternal {
			t.Errorf("%s on a closed database: %v", name, err)
		}
	}
}
