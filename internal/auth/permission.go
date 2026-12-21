// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package auth decides who is calling and what they may do: roles, scopes, password hashes, local and break-glass
// accounts, and tokens (docs/concepts/05-roles-and-auth.md). OIDC login is in the package oidc below it.
package auth

import (
	"fmt"
	"slices"
)

// Role is the one role of a user. The roles are ordered: each includes everything the one before it may do.
type Role string

// The roles, in order.
const (
	Reader        Role = "reader"
	Developer     Role = "developer"
	SecurityAdmin Role = "security-admin"
	Admin         Role = "admin"
)

var roles = []Role{Reader, Developer, SecurityAdmin, Admin}

// rank is the place of r in the order, or -1 for a role this version does not know.
func (r Role) rank() int { return slices.Index(roles, r) }

// ParseRole returns the role named s. An unknown role is an error, never a role without rights that passes.
func ParseRole(s string) (Role, error) {
	r := Role(s)
	if r.rank() < 0 {
		return "", fmt.Errorf("unknown role %q; want reader, developer, security-admin, or admin", s)
	}
	return r, nil
}

// Scope is one permission. A token carries scopes; a role grants them. The names are those of the table of roles
// and permissions in docs/concepts/05-roles-and-auth.md.
type Scope string

// The scopes.
const (
	Pull              Scope = "pull"
	PackagesRead      Scope = "packages.read"
	ExemptionsRequest Scope = "exemptions.request"
	ExemptionsApprove Scope = "exemptions.approve"
	PackagesBlock     Scope = "packages.block"
	PackagesRelease   Scope = "packages.release"
	PolicyWrite       Scope = "policy.write"
	AlertsWrite       Scope = "alerts.write"
	AuditRead         Scope = "audit.read"
	StatusRead        Scope = "status.read"
	SettingsRead      Scope = "settings.read"
	MetricsRead       Scope = "metrics.read"
	QuarantineRead    Scope = "quarantine.read"
	QuarantineWrite   Scope = "quarantine.write"
	MirrorsWrite      Scope = "mirrors.write"
	CacheWrite        Scope = "cache.write"
	UsersWrite        Scope = "users.write"
	TokensWrite       Scope = "tokens.write"
	AuthWrite         Scope = "auth.write"
	UsersRead         Scope = "users.read"
	TokensRead        Scope = "tokens.read"
)

// minRole is the lowest role that has each scope.
var minRole = map[Scope]Role{
	PackagesRead:      Reader,
	Pull:              Developer,
	ExemptionsRequest: Developer,
	ExemptionsApprove: SecurityAdmin,
	PackagesBlock:     SecurityAdmin,
	PackagesRelease:   SecurityAdmin,
	PolicyWrite:       SecurityAdmin,
	AlertsWrite:       SecurityAdmin,
	AuditRead:         SecurityAdmin,
	StatusRead:        SecurityAdmin,
	SettingsRead:      SecurityAdmin,
	MetricsRead:       SecurityAdmin,
	QuarantineRead:    SecurityAdmin,
	QuarantineWrite:   SecurityAdmin,
	MirrorsWrite:      Admin,
	CacheWrite:        Admin,
	UsersWrite:        Admin,
	TokensWrite:       Admin,
	AuthWrite:         Admin,
	UsersRead:         Admin,
	TokensRead:        Admin,
}

// Scopes returns every scope, in the order of the table of roles and permissions.
func Scopes() []Scope {
	return []Scope{PackagesRead, Pull, ExemptionsRequest, ExemptionsApprove, PackagesBlock, PackagesRelease,
		PolicyWrite, AlertsWrite, AuditRead, StatusRead, SettingsRead, MetricsRead, QuarantineRead, QuarantineWrite,
		MirrorsWrite, CacheWrite, UsersWrite, TokensWrite, AuthWrite, UsersRead, TokensRead}
}

// ParseScope returns the scope named s, or an error for a scope this version does not know.
func ParseScope(s string) (Scope, error) {
	if _, ok := minRole[Scope(s)]; !ok {
		return "", fmt.Errorf("unknown scope %q", s)
	}
	return Scope(s), nil
}

// Has reports whether role r grants scope s. An unknown role or scope grants nothing.
func (r Role) Has(s Scope) bool {
	m, ok := minRole[s]
	return ok && r.rank() >= 0 && r.rank() >= m.rank()
}

// personOnly reports whether no token may hold s: users, tokens, login settings, and the acknowledgment of an alert
// need a logged-in person or the command line on the host, so a leaked token cannot make another account or token
// or silence the alert of its own use (decision 0051).
func personOnly(s Scope) bool {
	return s == UsersWrite || s == TokensWrite || s == AuthWrite || s == AlertsWrite
}

// personDecision reports whether s is a decision of a person, which a machine token cannot make.
func personDecision(s Scope) bool { return s == ExemptionsApprove || s == PackagesRelease }

// tokenMayHold reports whether a token of kind, personal or machine, may carry s.
func tokenMayHold(kind TokenKind, machine bool, s Scope) bool {
	switch {
	case personOnly(s):
		return false
	case kind == PullToken:
		return s == Pull
	case kind != APIToken || s == Pull:
		return false
	}
	return !machine || !personDecision(s)
}

// userPortScope reports whether a personal API token with s may be created on the user port; any other scope needs
// the admin port.
func userPortScope(s Scope) bool { return s == PackagesRead || s == ExemptionsRequest }

// TokenScopes returns the scopes that an API token created by a person of role r on port p may carry, in the order
// of Scopes: those the role has and a token may hold, and on the user port for a personal token only packages.read
// and exemptions.request. CreateToken checks each again.
func TokenScopes(r Role, machine bool, p Port) []Scope {
	var out []Scope
	for _, s := range Scopes() {
		if r.Has(s) && tokenMayHold(APIToken, machine, s) && (machine || p == AdminPort || userPortScope(s)) {
			out = append(out, s)
		}
	}
	return out
}
