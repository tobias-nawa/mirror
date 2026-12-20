// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import "time"

// The calls of `mirror token` (docs/concepts/11-host-operation.md, Tokens).
const (
	CallTokenCreate = "token.create"
	CallTokenList   = "token.list"
	CallTokenRotate = "token.rotate"
	CallTokenRevoke = "token.revoke"
)

// TokenCreateArgs are the arguments of CallTokenCreate: a machine token of kind pull or api.
type TokenCreateArgs struct {
	Kind    string   `json:"kind"`
	Name    string   `json:"name"`
	Scopes  []string `json:"scopes,omitempty"`
	Mirrors []string `json:"mirrors,omitempty"`
	// Expires is the lifetime in the form of the config file, such as "90d"; empty means auth.token_expiry.
	Expires string `json:"expires,omitempty"`
}

// TokenIDArgs are the arguments of CallTokenRotate and CallTokenRevoke.
type TokenIDArgs struct {
	ID string `json:"id"`
}

// TokenCreated is the one item of CallTokenCreate and CallTokenRotate. Token is the value, shown once: the server
// sends it in this item and nowhere else, and the command writes it to stdout only.
type TokenCreated struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Kind    string    `json:"kind"`
	Scopes  []string  `json:"scopes"`
	Mirrors []string  `json:"mirrors,omitempty"`
	Expires time.Time `json:"expires"`
	Token   string    `json:"token"`
	// RotatedFrom is the id of the old token after a rotation, and OldWorksUntil the end of its overlap.
	RotatedFrom   string     `json:"rotated_from,omitempty"`
	OldWorksUntil *time.Time `json:"old_works_until,omitempty"`
}

// UserRef names a user by id and current name.
type UserRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// TokenInfo is one item of CallTokenList: a token without its value or the hash of its secret. The names follow the
// Token schema of the admin API (api/openapi.yaml), with created_by_name added.
type TokenInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Owner is the user of a personal token; nil for a machine token.
	Owner  *UserRef `json:"owner,omitempty"`
	Scopes []string `json:"scopes"`
	// Mirrors is empty for every mirror.
	Mirrors []string `json:"mirrors,omitempty"`
	// CreatedBy is the stored actor, user:<id> or local:<name>; CreatedByName is the current name of that user,
	// or CreatedBy itself for another actor.
	CreatedBy     string     `json:"created_by"`
	CreatedByName string     `json:"created_by_name"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	RotatedFrom   string     `json:"rotated_from,omitempty"`
	ReplacedBy    string     `json:"replaced_by,omitempty"`
	GraceUntil    *time.Time `json:"grace_until,omitempty"`
	State         string     `json:"state"`
	// LastUsedAt is the last use this node saw; nil while the node keeps no such state.
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// TokenRevoked is the one item of CallTokenRevoke. Already is true when the token was revoked before, at RevokedAt;
// the call then changed nothing.
type TokenRevoked struct {
	ID        string    `json:"id"`
	RevokedAt time.Time `json:"revoked_at"`
	Already   bool      `json:"already"`
}
