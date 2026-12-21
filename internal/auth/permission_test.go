// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"errors"
	"slices"
	"testing"
)

// roleTable is the table of roles and permissions of docs/concepts/05-roles-and-auth.md: for each scope, whether
// reader, developer, security-admin, and admin have it.
var roleTable = []struct {
	scope Scope
	has   [4]bool
}{
	{PackagesRead, [4]bool{true, true, true, true}},
	{Pull, [4]bool{false, true, true, true}},
	{ExemptionsRequest, [4]bool{false, true, true, true}},
	{ExemptionsApprove, [4]bool{false, false, true, true}},
	{PackagesBlock, [4]bool{false, false, true, true}},
	{PackagesRelease, [4]bool{false, false, true, true}},
	{PolicyWrite, [4]bool{false, false, true, true}},
	{AlertsWrite, [4]bool{false, false, true, true}},
	{AuditRead, [4]bool{false, false, true, true}},
	{StatusRead, [4]bool{false, false, true, true}},
	{SettingsRead, [4]bool{false, false, true, true}},
	{MetricsRead, [4]bool{false, false, true, true}},
	{QuarantineRead, [4]bool{false, false, true, true}},
	{QuarantineWrite, [4]bool{false, false, true, true}},
	{MirrorsWrite, [4]bool{false, false, false, true}},
	{CacheWrite, [4]bool{false, false, false, true}},
	{UsersWrite, [4]bool{false, false, false, true}},
	{TokensWrite, [4]bool{false, false, false, true}},
	{AuthWrite, [4]bool{false, false, false, true}},
	{UsersRead, [4]bool{false, false, false, true}},
	{TokensRead, [4]bool{false, false, false, true}},
}

// tokenTable is the table of token kinds: whether a personal pull, personal API, machine pull, and machine API token
// may hold each scope. No token holds users.write, tokens.write, auth.write, or alerts.write (decision 0051); a machine
// token cannot approve or release.
var tokenTable = map[Scope][4]bool{
	Pull:              {true, false, true, false},
	PackagesRead:      {false, true, false, true},
	ExemptionsRequest: {false, true, false, true},
	ExemptionsApprove: {false, true, false, false},
	PackagesBlock:     {false, true, false, true},
	PackagesRelease:   {false, true, false, false},
	PolicyWrite:       {false, true, false, true},
	AlertsWrite:       {false, false, false, false},
	AuditRead:         {false, true, false, true},
	StatusRead:        {false, true, false, true},
	SettingsRead:      {false, true, false, true},
	MetricsRead:       {false, true, false, true},
	QuarantineRead:    {false, true, false, true},
	QuarantineWrite:   {false, true, false, true},
	MirrorsWrite:      {false, true, false, true},
	CacheWrite:        {false, true, false, true},
	UsersWrite:        {false, false, false, false},
	TokensWrite:       {false, false, false, false},
	AuthWrite:         {false, false, false, false},
	UsersRead:         {false, true, false, true},
	TokensRead:        {false, true, false, true},
}

func TestTablesCoverEveryScope(t *testing.T) {
	t.Parallel()
	if len(roleTable) != len(Scopes()) || len(tokenTable) != len(Scopes()) {
		t.Fatalf("the tables have %d and %d scopes; the package has %d", len(roleTable), len(tokenTable),
			len(Scopes()))
	}
	for i, s := range Scopes() {
		if roleTable[i].scope != s {
			t.Errorf("row %d of the role table is %s, want %s", i, roleTable[i].scope, s)
		}
		if _, err := ParseScope(string(s)); err != nil {
			t.Error(err)
		}
	}
}

func TestRoleAllows(t *testing.T) {
	t.Parallel()
	for _, row := range roleTable {
		for i, r := range roles {
			got := Allow(PersonActor(Person{ID: 1, Name: "p", Role: r}), row.scope, "npm-main") == nil
			if got != row.has[i] || r.Has(row.scope) != row.has[i] {
				t.Errorf("%s with %s: %v, want %v", r, row.scope, got, row.has[i])
			}
		}
		if err := Allow(PersonActor(Person{Name: "p", Role: "root"}), row.scope, ""); !errors.Is(err, ErrForbidden) {
			t.Errorf("unknown role with %s: %v", row.scope, err)
		}
		local := Allow(LocalActor("root"), row.scope, "") == nil
		if local != (row.scope != Pull) {
			t.Errorf("operator on the host with %s: %v", row.scope, local)
		}
	}
}

// TestTokenAllows gives each kind of token every scope, with an owner of each role, and checks that it may use
// exactly the scopes that its kind may hold and that its owner's role grants now.
func TestTokenAllows(t *testing.T) {
	t.Parallel()
	kinds := []struct {
		kind    TokenKind
		machine bool
	}{{PullToken, false}, {APIToken, false}, {PullToken, true}, {APIToken, true}}
	for k, kc := range kinds {
		for i, r := range roles {
			c := Credential{ID: "tok1", Name: "t", Kind: kc.kind, Scopes: Scopes()}
			if !kc.machine {
				c.Owner = &Person{ID: 1, Name: "p", Role: r}
			}
			for _, row := range roleTable {
				want := tokenTable[row.scope][k] && (kc.machine || row.has[i])
				got := Allow(tokenActor(c), row.scope, "npm-main") == nil
				if got != want {
					t.Errorf("%s token (machine %v, owner %s) with %s: %v, want %v", kc.kind, kc.machine, r,
						row.scope, got, want)
				}
				if tokenMayHold(kc.kind, kc.machine, row.scope) != tokenTable[row.scope][k] {
					t.Errorf("tokenMayHold(%s, %v, %s) differs from the table", kc.kind, kc.machine, row.scope)
				}
			}
		}
	}
}

func TestAllowEdges(t *testing.T) {
	t.Parallel()
	pull := Credential{ID: "tok1", Name: "t", Kind: PullToken, Scopes: []Scope{Pull},
		Mirrors: []string{"npm-main"}}
	api := Credential{ID: "tok1", Name: "t", Kind: APIToken, Scopes: []Scope{StatusRead}}
	for _, c := range []struct {
		name  string
		actor Actor
		scope Scope
		mir   string
		ok    bool
	}{
		{"pull token on its mirror", tokenActor(pull), Pull, "npm-main", true},
		{"pull token on another mirror", tokenActor(pull), Pull, "pypi-main", false},
		{"API token without the scope", tokenActor(api), AuditRead, "", false},
		{"unknown scope", LocalActor("root"), Scope("everything"), "", false},
		{"no actor", Actor{}, PackagesRead, "", false},
	} {
		err := Allow(c.actor, c.scope, c.mir)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrForbidden)) {
			t.Errorf("%s: %v, want allowed %v", c.name, err, c.ok)
		}
	}
}

func TestTokenUsableOn(t *testing.T) {
	t.Parallel()
	pull := tokenActor(Credential{ID: "a", Kind: PullToken, Scopes: []Scope{Pull}})
	api := tokenActor(Credential{ID: "b", Kind: APIToken, Scopes: []Scope{StatusRead}})
	metrics := tokenActor(Credential{ID: "c", Kind: APIToken, Scopes: []Scope{MetricsRead}})
	person := PersonActor(Person{Name: "p", Role: Admin})
	for _, c := range []struct {
		name  string
		actor Actor
		port  Port
		ok    bool
	}{
		{"pull on repository", pull, RepositoryPort, true},
		{"pull on user", pull, UserPort, false},
		{"pull on admin", pull, AdminPort, false},
		{"pull on metrics", pull, MetricsPort, false},
		{"API on repository", api, RepositoryPort, false},
		{"API on user", api, UserPort, true},
		{"API on admin", api, AdminPort, true},
		{"API without metrics.read on metrics", api, MetricsPort, false},
		{"API with metrics.read on metrics", metrics, MetricsPort, true},
		{"API on an unknown port", api, Port("cluster"), false},
		{"person", person, AdminPort, false},
	} {
		if got := TokenUsableOn(c.actor, c.port); got != c.ok {
			t.Errorf("%s: %v, want %v", c.name, got, c.ok)
		}
	}
}

func TestActorNames(t *testing.T) {
	t.Parallel()
	owner := Person{ID: 7, Name: "alice", Role: Developer}
	tok := tokenActor(Credential{ID: "tok1", Owner: &owner})
	for _, c := range []struct {
		actor Actor
		want  string
	}{
		{PersonActor(owner), "user:7"},
		{tok, "token:tok1"},
		{LocalActor("root"), "local:root"},
		{Actor{}, ""},
	} {
		if got := c.actor.Name(); got != c.want {
			t.Errorf("Name = %q, want %q", got, c.want)
		}
	}
	if p, ok := tok.Person(); !ok || p.ID != 7 {
		t.Errorf("Person of a personal token = %+v, %v", p, ok)
	}
	if _, ok := LocalActor("root").Person(); ok {
		t.Error("an operator on the host has no person")
	}
	if _, ok := PersonActor(owner).Token(); ok {
		t.Error("a person is no token")
	}
	if !LocalActor("root").IsLocal() || PersonActor(owner).IsLocal() {
		t.Error("IsLocal")
	}
}

func TestParseRole(t *testing.T) {
	t.Parallel()
	for _, r := range roles {
		if got, err := ParseRole(string(r)); err != nil || got != r {
			t.Errorf("ParseRole(%s) = %s, %v", r, got, err)
		}
	}
	for _, bad := range []string{"", "Admin", "root", "security_admin"} {
		if _, err := ParseRole(bad); err == nil {
			t.Errorf("ParseRole(%q) passed", bad)
		}
	}
}

func TestTokenScopes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		role    Role
		machine bool
		port    Port
		want    []Scope
	}{
		{Reader, false, UserPort, []Scope{PackagesRead}},
		{Developer, false, UserPort, []Scope{PackagesRead, ExemptionsRequest}},
		{Admin, false, UserPort, []Scope{PackagesRead, ExemptionsRequest}},
		{SecurityAdmin, false, AdminPort, []Scope{PackagesRead, ExemptionsRequest, ExemptionsApprove, PackagesBlock,
			PackagesRelease, PolicyWrite, AuditRead, StatusRead, SettingsRead, MetricsRead, QuarantineRead,
			QuarantineWrite}},
		{Admin, true, AdminPort, []Scope{PackagesRead, ExemptionsRequest, PackagesBlock, PolicyWrite, AuditRead,
			StatusRead, SettingsRead, MetricsRead, QuarantineRead, QuarantineWrite, MirrorsWrite, CacheWrite,
			UsersRead, TokensRead}},
		{Role("auditor"), false, AdminPort, nil},
	}
	for _, tt := range tests {
		if got := TokenScopes(tt.role, tt.machine, tt.port); !slices.Equal(got, tt.want) {
			t.Errorf("TokenScopes(%s, %v, %s) = %v, want %v", tt.role, tt.machine, tt.port, got, tt.want)
		}
	}
}
