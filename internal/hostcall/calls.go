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
