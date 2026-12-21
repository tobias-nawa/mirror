// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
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

// TestUserSessions counts the sessions of a user that have not reached their end, from the sessions of the store.
func TestUserSessions(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	for i, end := range []time.Duration{time.Hour, 2 * time.Hour, -time.Minute} {
		login := x.clock.Add(-3 * time.Hour)
		err := x.st.WriteAgreed(ctx, func(a *store.Agreed) error {
			return a.CreateSession(ctx, store.Session{IDSHA256: sha256.Sum256([]byte{byte(i)}), UserID: x.admin.ID,
				Port: store.SessionAdminPort, CreatedAt: login, ExpiresAt: x.clock.Add(end)})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if u, err := x.api.GetUser(ctx, x.who, strconv.FormatInt(x.admin.ID, 10)); err != nil || u.Sessions != 2 {
		t.Errorf("getUser: %+v, %v", u, err)
	}
	p, err := x.api.ListUsers(ctx, x.who, query(t, "prefix=alice", UserListParams))
	if err != nil || len(p.Items) != 1 || p.Items[0].Sessions != 2 {
		t.Errorf("listUsers: %+v, %v", p, err)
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
		"owner=" + owner:                "laptop",
		"machine=false":                 "laptop",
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
	for _, raw := range []string{"kind=x", "state=x", "sort=x", "owner=0", "machine=yes",
		"machine=false&owner=" + owner, "owner=" + owner + "&machine=true"} {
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
// wrongScope returns a caller that passed Authenticate with a token that has status.read only.
func (x *accountsTest) wrongScope(t *testing.T) APICaller {
	t.Helper()
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "status", Port: auth.AdminPort,
		Scopes: []auth.Scope{auth.StatusRead}})
	who, err := x.api.Authenticate(addrCtx("192.0.2.1"), bearer(AdminAPIPort, tok))
	if err != nil {
		t.Fatal(err)
	}
	return who
}

// refusedFor reports whether err is forbidden and names scope as the one that is missing.
func refusedFor(err error, scope string) bool {
	return codeOf(err) == ProblemForbidden && strings.Contains(err.Error(), "the scope "+scope+";")
}

func TestAccountReadsRefuse(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	q := query(t, "", nil)
	id := strconv.FormatInt(x.admin.ID, 10)
	wrong := x.wrongScope(t)
	for _, c := range []struct {
		name, scope string
		err         error
	}{
		{"ListUsers", "users.read", second(x.api.ListUsers(ctx, wrong, q))},
		{"GetUser", "users.read", second(x.api.GetUser(ctx, wrong, id))},
		{"ListTokens", "tokens.read", second(x.api.ListTokens(ctx, wrong, q))},
		{"GetToken", "tokens.read", second(x.api.GetToken(ctx, wrong, x.personal))},
	} {
		if !refusedFor(c.err, c.scope) {
			t.Errorf("%s with status.read only: %v", c.name, c.err)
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

// TestListLongestNames pages one entry at a time through users and tokens with names of the longest length that
// internal/auth accepts, so the cursor holds every name the store can get.
func TestListLongestNames(t *testing.T) {
	x := newAccountsTest(t)
	ctx := context.Background()
	long := strings.Repeat("z", 64)
	if _, err := x.m.CreateUser(ctx, operator("root"), auth.NewUser{Name: long, Role: auth.Reader,
		Password: "correct horse battery staple"}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.m.CreateUser(ctx, operator("root"), auth.NewUser{Name: long + "z", Role: auth.Reader,
		Password: "correct horse battery staple"}); err == nil {
		t.Fatal("auth takes a name of 65 bytes; the cursor test must use the new bound")
	}
	issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: long, Port: auth.AdminPort,
		Scopes: []auth.Scope{auth.StatusRead}})
	for _, sort := range []string{"name", "-name"} {
		users := walk(t, func(raw string) (Page[UserView], error) {
			return x.api.ListUsers(ctx, x.who, query(t, raw, UserListParams))
		}, "sort="+sort)
		tokens := walk(t, func(raw string) (Page[TokenView], error) {
			return x.api.ListTokens(ctx, x.who, query(t, raw, TokenListParams))
		}, "sort="+sort)
		if users != 4 || tokens != 3 {
			t.Errorf("sort %s: %d users, %d tokens", sort, users, tokens)
		}
	}
}

// walk reads every page of a list with limit=1 and returns the number of items.
func walk[T any](t *testing.T, list func(raw string) (Page[T], error), raw string) int {
	t.Helper()
	n, cursor := 0, ""
	for range 10 {
		q := raw + "&limit=1"
		if cursor != "" {
			q += "&cursor=" + cursor
		}
		p, err := list(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		n += len(p.Items)
		if cursor = p.Next; cursor == "" {
			return n
		}
	}
	t.Fatalf("%s: more than 10 pages", raw)
	return n
}

// TestOwnersReadOnlyThePage: the owners of a page of tokens are read by their ids, and no other user.
func TestOwnersReadOnlyThePage(t *testing.T) {
	r := &recordNames{users: map[int64]string{7: "alice", 8: "bob"}}
	got, err := ownersOf(context.Background(), r, []store.Token{{ID: "a", OwnerID: 7}, {ID: "b"}, {ID: "c", OwnerID: 7}})
	if err != nil || len(got) != 1 || got[7].Name != "alice" || fmt.Sprint(r.askedUsers) != "[[7]]" {
		t.Errorf("%v %v, asked %v", got, err, r.askedUsers)
	}
	r.fail = true
	if _, err := ownersOf(context.Background(), r, nil); err == nil {
		t.Error("a failed read passed")
	}
}

// recordNames is a nameReader that records the ids it was asked for.
type recordNames struct {
	users       map[int64]string
	tokens      map[string]store.TokenName
	askedUsers  [][]int64
	askedTokens [][]string
	// fail fails both reads, failUsers only the one of users.
	fail, failUsers bool
}

func (r *recordNames) UserNames(_ context.Context, ids []int64) (map[int64]string, error) {
	r.askedUsers = append(r.askedUsers, slices.Clone(ids))
	if r.fail || r.failUsers {
		return nil, errors.New("down")
	}
	out := map[int64]string{}
	for _, id := range ids {
		if n, ok := r.users[id]; ok {
			out[id] = n
		}
	}
	return out, nil
}

func (r *recordNames) TokenNames(_ context.Context, ids []string) (map[string]store.TokenName, error) {
	r.askedTokens = append(r.askedTokens, slices.Clone(ids))
	if r.fail {
		return nil, errors.New("down")
	}
	out := map[string]store.TokenName{}
	for _, id := range ids {
		if n, ok := r.tokens[id]; ok {
			out[id] = n
		}
	}
	return out, nil
}

// TestAccountReadFaults fails each database call of the reads of users and tokens once: each read then answers
// with the error, and the next run reads.
func TestAccountReadFaults(t *testing.T) {
	x := newAccountsTest(t)
	id := strconv.FormatInt(x.admin.ID, 10)
	for name, op := range map[string]func(context.Context) error{
		"ListUsers": func(c context.Context) error {
			_, err := x.api.ListUsers(c, x.who, query(t, "", UserListParams))
			return err
		},
		"GetUser": func(c context.Context) error { _, err := x.api.GetUser(c, x.who, id); return err },
		"ListTokens": func(c context.Context) error {
			_, err := x.api.ListTokens(c, x.who, query(t, "", TokenListParams))
			return err
		},
		"GetToken": func(c context.Context) error { _, err := x.api.GetToken(c, x.who, x.personal); return err },
	} {
		sweepFaults(t, name, op)
	}
}
