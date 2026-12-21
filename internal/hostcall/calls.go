// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import "time"

// Caller is the operating system account of a caller of the local socket, as the kernel reports it
// (decision 0047). The server reads it; a client never sends it.
type Caller struct {
	// Name is the account name, DOMAIN\name on Windows. Empty when the system knows no name for the id.
	Name string
	// ID is the user id on Linux and macOS and the SID on Windows.
	ID string
	// IDKind is "uid" or "sid", the name of the note that holds ID in an audit log entry.
	IDKind string
	// PID is the process id of the caller.
	PID int
}

// CallStatus is the call of `mirror status`. It changes nothing and takes no arguments.
const CallStatus = "status"

// Status is the one item of CallStatus: the state of this node (docs/concepts/11-host-operation.md, Status).
type Status struct {
	Node    string    `json:"node"`
	NodeID  string    `json:"node_id"`
	Serving bool      `json:"serving"`
	Version string    `json:"version"`
	Started time.Time `json:"started"`
}

// CallUpdateCheck is the call of `mirror update check`: the result of the last daily check for a new release of
// mirror, or with Now a check at once (docs/concepts/15-updates.md, The daily check). It writes no audit log entry.
const CallUpdateCheck = "update.check"

// UpdateCheckArgs are the arguments of CallUpdateCheck.
type UpdateCheckArgs struct {
	// Now asks for a check at once, before the answer.
	Now bool `json:"now,omitempty"`
}

// UpdateCheck is the one item of CallUpdateCheck. The times are zero when they do not apply.
type UpdateCheck struct {
	// Enabled is update.check; Running is the version of the node.
	Enabled bool   `json:"enabled"`
	Running string `json:"running"`
	// CheckedAt is the last check, zero before the first; Next is the next one, zero while the check is off.
	CheckedAt time.Time `json:"checked_at"`
	Next      time.Time `json:"next"`
	// Outcome is newest, available, cooldown, failed, or refused; empty before the first check. Reason says why a
	// check failed or refused the manifest; Freshness why the newest release is unknown.
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason"`
	Freshness string `json:"freshness"`
	// Newest, Published, and Offered are the last release the node accepted, its release date, and the end of its
	// cooldown; GoodAt is when the node accepted it.
	Newest    string    `json:"newest"`
	Published time.Time `json:"published"`
	Offered   time.Time `json:"offered"`
	GoodAt    time.Time `json:"good_at"`
}
