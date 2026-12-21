// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"encoding/json"
	"time"
)

// The calls of `mirror audit` and `mirror session` (docs/concepts/11-host-operation.md, The command list).
const (
	CallAuditExport = "audit.export"
	CallSessionList = "session.list"
	CallSessionEnd  = "session.end"
)

// AuditExportArgs are the filters of CallAuditExport. A zero field does not filter.
type AuditExportArgs struct {
	// Since is the first time, Until the time after the last.
	Since   *time.Time `json:"since,omitempty"`
	Until   *time.Time `json:"until,omitempty"`
	Mirror  string     `json:"mirror,omitempty"`
	Package string     `json:"package,omitempty"`
	Version string     `json:"version,omitempty"`
	// User is the name of a user, Token the id of a token: the actor of the entries.
	User  string `json:"user,omitempty"`
	Token string `json:"token,omitempty"`
	// Kind is "pull", "change", or one kind of entry.
	Kind string `json:"kind,omitempty"`
}

// AuditLine is one item of CallAuditExport: one line of the JSON Lines export of the audit log, an entry or a head
// of a node, as internal/audit writes it, and the current name of the actor of an entry where one is known. A token
// appears by its id and name, never by value.
type AuditLine struct {
	Line json.RawMessage `json:"line"`
	// ActorName is the name of a user or a token; ActorOwner is the name of the owner of a personal token.
	ActorName  string `json:"actor_name,omitempty"`
	ActorOwner string `json:"actor_owner,omitempty"`
}

// SessionListArgs are the arguments of CallSessionList: the sessions of one user by name, or of every user.
type SessionListArgs struct {
	User string `json:"user,omitempty"`
}

// SessionInfo is one item of CallSessionList: a session by its reference, never by its value.
type SessionInfo struct {
	Ref       string     `json:"ref"`
	User      UserRef    `json:"user"`
	Port      string     `json:"port"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
}

// SessionEndArgs are the arguments of CallSessionEnd.
type SessionEndArgs struct {
	Ref string `json:"ref"`
}

// SessionEnded is the one item of CallSessionEnd.
type SessionEnded struct {
	Ref string `json:"ref"`
}
