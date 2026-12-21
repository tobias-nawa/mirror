// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package policy decides whether mirror serves one version of one package on one mirror. It follows the order of
// checks in docs/concepts/04-policy-model.md. The package does no I/O, never reads the clock, and imports no package
// of mirror: the caller passes the current time, the confirmation state, the feed result, the merged policy, and the
// facts of the version as plain values, so a version gets the same decision on every path.
package policy

import "time"

// Action is what a decision does with the request. The zero value decides nothing, so a forgotten decision never
// serves.
type Action uint8

// The actions of the column "Decision" in the reason code table.
const (
	// ActionNone means the node decided nothing: the request gets the error no-quorum.
	ActionNone Action = iota
	// ActionBlock means the version is left out of a version list and a direct request gets an error.
	ActionBlock
	// ActionServe means the version is listed and served.
	ActionServe
)

// String returns the word the reason code table uses.
func (a Action) String() string {
	switch a {
	case ActionBlock:
		return "block"
	case ActionServe:
		return "serve"
	}
	return "none"
}

// Code is a reason code. The strings are stable: the audit log, both web UIs, the client error, and both APIs use
// them.
type Code string

// The reason codes, in the order of the table "Reason codes" in docs/concepts/04-policy-model.md.
const (
	CodeOK                 Code = "ok"
	CodeAllowList          Code = "allow-list"
	CodeExemption          Code = "exemption"
	CodeMalwareRelease     Code = "malware-release"
	CodeDryRun             Code = "dry-run"
	CodeNoQuorum           Code = "no-quorum"
	CodePolicyUnavailable  Code = "policy-unavailable"
	CodePrivateNamespace   Code = "private-namespace"
	CodeDenyList           Code = "deny-list"
	CodeMalware            Code = "malware"
	CodeFeedUnavailable    Code = "feed-unavailable"
	CodeHashMissing        Code = "hash-missing"
	CodeHashMismatch       Code = "hash-mismatch"
	CodeInstallScript      Code = "install-script"
	CodeExternalSource     Code = "external-source"
	CodePublishTimeMissing Code = "publish-time-missing"
	CodeCooldownActive     Code = "cooldown-active"
)

// Codes returns every reason code in the order of the table in the policy model.
func Codes() []Code {
	return []Code{
		CodeOK, CodeAllowList, CodeExemption, CodeMalwareRelease, CodeDryRun, CodeNoQuorum, CodePolicyUnavailable,
		CodePrivateNamespace, CodeDenyList, CodeMalware, CodeFeedUnavailable, CodeHashMissing, CodeHashMismatch,
		CodeInstallScript, CodeExternalSource, CodePublishTimeMissing, CodeCooldownActive,
	}
}

// Decision is the result for one version, or for one file where the package type gives facts per file.
type Decision struct {
	Action Action
	Code   Code
	// Check is the number of the check that ended the walk, 0 to 9.
	Check int
	// Until is the time the age of the version reaches the cooldown, set when check 9 found the age below it. It is
	// the zero time otherwise.
	Until time.Time
	// WouldBlock is the code of the block that dry run did not apply. The audit log records it. It is empty unless
	// dry run changed the result of check 8 or 9.
	WouldBlock Code
	// Alert is true when the decision raises an alert: a hash that differs from the hash record, or a new feed
	// report that ended a release of the version (the alert malware-release-voided).
	Alert bool
	// Quarantine is true when the cached files of the version go to quarantine: the feed reports it as malware.
	Quarantine bool
}

// Input is everything one decision depends on.
type Input struct {
	// Now is the current time on the clock of the node that answers. The zero time blocks.
	Now time.Time
	// Confirmation is the confirmation this node holds.
	Confirmation Confirmation
	// Policy is the merged policy of the mirror, from Merge. Nil blocks with policy-unavailable.
	Policy *Policy
	// Feed is what the malware feed says about this version.
	Feed Feed
	// Version holds the facts of the version from the upstream metadata and the hash record.
	Version Version
}

// Confirmation is the confirmation of the leader that this node holds (decision 0037). A single node confirms
// itself: it passes Held true and Age 0.
type Confirmation struct {
	Held bool
	// Age is the time since the node sent the question that the confirmation answers, on its own clock.
	Age time.Duration
	// MaxAge is the agreed confirmation age of the cluster, DefaultConfirmationMaxAge unless an operator set it. It
	// is agreed cluster state, not mirror policy, so it is checked before the policy is read. 0 is allowed.
	MaxAge time.Duration
}

// DefaultConfirmationMaxAge is the age of the confirmation a node needs to decide (decision 0037).
const DefaultConfirmationMaxAge = 5 * time.Second

// NameInput is what a decision by name depends on: the facts that exist before mirror asks an upstream.
type NameInput struct {
	Now          time.Time
	Confirmation Confirmation
	Policy       *Policy
	// Package is the package name, normalized by the rule of the package type (see Normalizer).
	Package string
}

// FeedStatus says whether the feed data lists a version. The zero value is unknown and blocks.
type FeedStatus uint8

// The states of a feed lookup.
const (
	FeedUnknown FeedStatus = iota
	FeedNotListed
	FeedListed
)

// Feed is the result of a lookup in the malware feed data.
type Feed struct {
	Status FeedStatus
	// ReadAt is the time of the last feed read. The zero time means the feed was never read.
	ReadAt time.Time
	// Reports are the ids of the records that list the version now. A release of the database counts only while
	// each of them is one that the release answered.
	Reports []string
}

// HashState is the result of comparing the hashes of the version. The caller compares; the zero value is unknown and
// blocks.
type HashState uint8

// The results of check 4.
const (
	HashUnknown HashState = iota
	// HashMissing means the upstream metadata states no hash.
	HashMissing
	// HashMismatch means a hash record exists and the upstream states or sends another hash.
	HashMismatch
	// HashMatch means the hash equals the hash record.
	HashMatch
	// HashFirstSeen means the upstream states a hash and no hash record exists yet.
	HashFirstSeen
)

// Version holds the facts of one version, or of one file where the package type gives the publish time per file.
// Package is the normalized name: a name that the normalizer of the package type would change or refuse blocks.
// Version is compared by its keys (see TypeLayer.DenyKey and TypeLayer.ExactKey): a version a rule of the package
// type refuses blocks.
type Version struct {
	Package string
	Version string
	// Published is the publish time in the upstream metadata. It counts only when PublishedKnown is true and the time
	// is not zero.
	Published      time.Time
	PublishedKnown bool
	Hash           HashState
	// InstallScript is the install script flag of the npm metadata. Other package types ignore it.
	InstallScript bool
	// ExternalSources is true when the metadata names a dependency that the client fetches past mirror (decision
	// 0044). It blocks on every package type unless the mirror allows external sources, which only npm and Cargo
	// can.
	ExternalSources bool
}
