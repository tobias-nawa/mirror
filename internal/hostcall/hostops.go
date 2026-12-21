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

// The calls of `mirror alert` (docs/concepts/11-host-operation.md, The command list).
const (
	CallAlertList = "alert.list"
	CallAlertAck  = "alert.acknowledge"
)

// AlertInfo is one item of CallAlertList: an active alert as the status endpoint shows it
// (docs/concepts/12-alerts-and-metrics.md, "The alert model"). It never holds who acknowledged or a note.
type AlertInfo struct {
	ID         string       `json:"id"`
	Kind       string       `json:"kind"`
	Severity   string       `json:"severity"`
	Scope      string       `json:"scope"`
	Node       string       `json:"node"`
	NeedsAck   bool         `json:"needs_ack"`
	Count      int64        `json:"count"`
	RaisedAt   time.Time    `json:"raised_at"`
	LastSeenAt time.Time    `json:"last_seen_at"`
	Subject    AlertSubject `json:"subject"`
	Message    string       `json:"message"`
}

// AlertSubject is what an alert is about; an empty field does not apply. Refused names the fields that were left
// out because they failed a check.
type AlertSubject struct {
	Mirror      string   `json:"mirror,omitempty"`
	Type        string   `json:"type,omitempty"`
	Package     string   `json:"package,omitempty"`
	Version     string   `json:"version,omitempty"`
	File        string   `json:"file,omitempty"`
	Port        string   `json:"port,omitempty"`
	Certificate string   `json:"certificate,omitempty"`
	Setting     string   `json:"setting,omitempty"`
	Token       string   `json:"token,omitempty"`
	Node        string   `json:"node,omitempty"`
	Value       string   `json:"value,omitempty"`
	Limit       string   `json:"limit,omitempty"`
	Refused     []string `json:"refused,omitempty"`
}

// AlertAckArgs are the arguments of CallAlertAck: the ids of the alerts and the note, what the operator checked.
type AlertAckArgs struct {
	IDs  []string `json:"ids"`
	Note string   `json:"note"`
}

// AlertAcked is one item of CallAlertAck: the outcome for one id. Reason is empty when the alert was acknowledged,
// else one of the Ack reasons.
type AlertAcked struct {
	ID     string `json:"id"`
	Reason string `json:"reason,omitempty"`
}

// The reasons of AlertAcked for an alert that was not acknowledged.
const (
	AckNotFound  = "not-found"
	AckEnded     = "ended"
	AckMeasured  = "measured"
	AckOwnAction = "own-action"
)

// CallCacheShow is the call of `mirror cache show`.
const CallCacheShow = "cache.show"

// CacheShowArgs are the arguments of CallCacheShow: one mirror by name, or every mirror.
type CacheShowArgs struct {
	Mirror string `json:"mirror,omitempty"`
}

// CacheUse is one item of CallCacheShow: the use of the cache of this node against its limits
// (docs/concepts/09-storage-and-cache.md). The first item of a call without a mirror has no mirror: it is the whole
// cache, against the global cache.max_size and cache.min_free_disk.
type CacheUse struct {
	Mirror string `json:"mirror,omitempty"`
	// Mode is cache.mode in force: on, off, or keep; "removed" for a mirror whose uses outlive its config.
	Mode  string `json:"mode"`
	Blobs int64  `json:"blobs"`
	Bytes int64  `json:"bytes"`
	// MaxSize is cache.max_size in bytes; 0 for a mirror without its own limit.
	MaxSize int64 `json:"max_size,omitempty"`
	// MinFreeDisk is cache.min_free_disk in percent, on the item of the whole cache.
	MinFreeDisk int `json:"min_free_disk,omitempty"`
}

// CallCacheEvict is the call of `mirror cache evict`.
const CallCacheEvict = "cache.evict"

// CacheEvictArgs are the arguments of CallCacheEvict: the blobs of a package, or of one version, that a mirror uses.
type CacheEvictArgs struct {
	Mirror  string `json:"mirror"`
	Package string `json:"package"`
	Version string `json:"version,omitempty"`
}

// CacheEvicted is the one item of CallCacheEvict: the uses that ended, the bytes of their blobs, and the blobs left
// as they were because they were being sent.
type CacheEvicted struct {
	Uses  int   `json:"uses"`
	Bytes int64 `json:"bytes"`
	Held  int   `json:"held,omitempty"`
}

// CallBlockedList is the call of `mirror blocked list`.
const CallBlockedList = "blocked.list"

// BlockedListArgs are the arguments of CallBlockedList. Since is the first time as the operator gave it: RFC 3339,
// or a duration back from now that the server resolves with its own clock; empty means 7 days back.
type BlockedListArgs struct {
	Since   string `json:"since,omitempty"`
	Mirror  string `json:"mirror,omitempty"`
	Package string `json:"package,omitempty"`
}

// BlockedInfo is one item of CallBlockedList: the latest recorded block of one version, from the audit log. It is
// what a request was answered at Time, not a fresh decision.
type BlockedInfo struct {
	Time    time.Time `json:"time"`
	Mirror  string    `json:"mirror"`
	Package string    `json:"package"`
	Version string    `json:"version"`
	Code    string    `json:"code"`
}
