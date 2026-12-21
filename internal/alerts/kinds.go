// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

// Severity is how a team routes an alert: call someone, open a ticket, or show it.
type Severity string

// The severities, from the most severe.
const (
	Critical Severity = "critical"
	Warning  Severity = "warning"
	Info     Severity = "info"
)

func (s Severity) rank() int {
	switch s {
	case Critical:
		return 3
	case Warning:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Scope says where an alert holds: on one node, or in the agreed state, which every node shows.
type Scope string

// The scopes.
const (
	NodeScope    Scope = "node"
	ClusterScope Scope = "cluster"
)

// kind is one row of the tables of docs/concepts/12-alerts-and-metrics.md, "Alerts".
type kind struct {
	severity Severity
	scope    Scope
	// ack is set for an alert of an event, which ends only with the acknowledgment of a person.
	ack bool
	// check is the check of the status endpoint that the kind belongs to.
	check string
	// alone marks a kind that folds nothing and has no cap on the admin port: each event there is an alert of its
	// own. On another port its events fold into one alert of the port (see folds).
	alone bool
	// quiet marks a kind whose raise the caller logs itself, within its own limit.
	quiet bool
	// message says what happened, why, and what to do, without a field of the subject.
	message string
}

// The kinds that mirror raises. A kind of the concept that no code raises yet comes with that code.
var kinds = map[string]kind{
	"hash-mismatch": {Critical, ClusterScope, true, "integrity", false, false,
		"A file has another hash than its record and stays blocked. Compare the hashes in the audit entry, then ack."},
	"checksum-database-misbehavior": {Critical, NodeScope, true, "integrity", false, false,
		"The Go checksum database signed a conflicting tree head; this node uses no record of it until it " +
			"restarts. Report it, then ack."},
	"break-glass-login": {Critical, ClusterScope, true, "access", true, true,
		"Someone tried to log in as the break-glass admin. Check the audit entry with the client address, then ack."},
	"blob-damaged": {Warning, NodeScope, true, "integrity", false, false,
		"A stored file did not match its name and was moved to quarantine; mirror fetches it again. Check the " +
			"disk, then ack."},
	"publish-time-changed": {Warning, ClusterScope, true, "integrity", false, false,
		"The upstream states another publish time than the stored one, which stays. Compare the times in the " +
			"audit entry, then ack."},
	"feed-record-skipped": {Warning, NodeScope, true, "feed", false, false,
		"The malware feed names a record id in the form of a mirror token, and the record is left out. Check " +
			"the feed.update entry, then ack."},
	"own-approval": {Warning, ClusterScope, true, "access", false, false,
		"An exemption was approved by the user it is for. Another security admin or admin checks it, then acks."},
	"feed-update-failed": {Warning, NodeScope, false, "feed", false, false,
		"The malware feed data of a package type cannot be updated and stays as it was. The feed.update entry " +
			"has the reason."},
	"feed-record-unreadable": {Warning, NodeScope, false, "feed", false, false,
		"A record of the malware feed does not parse, so mirror blocks every version of the packages it names."},
	"checksum-database-unavailable": {Warning, NodeScope, false, "integrity", false, false,
		"The Go checksum database could not be reached for 5 minutes; Go module versions without a stored " +
			"record are blocked. Check that this node can reach it."},
	"local-socket-unavailable": {Warning, NodeScope, false, "access", false, false,
		"The local socket stopped until the next start; the ports keep serving. Restart mirror to use the " +
			"commands."},
	"update-check-failed": {Warning, NodeScope, false, "update", false, false,
		"The daily check could not fetch the release manifest of mirror. mirror update check has the reason; " +
			"check that this node reaches github.com."},
	"release-refused": {Warning, NodeScope, false, "update", false, false,
		"The release manifest of mirror failed a check and nothing was taken from it. mirror update check names " +
			"the check; report it if it stays."},
	"release-freshness-unknown": {Warning, NodeScope, false, "update", false, false,
		"The release timestamp of mirror is missing, expired, or names another manifest, so the newest release " +
			"is unknown. mirror update check has the reason."},
	"update-available": {Info, NodeScope, false, "update", false, false,
		"A newer signed release of mirror is out and its cooldown passed. Install it with mirror update."},
	// The node logs default-opened itself, with the key of the setting, which comes from the config file.
	"default-opened": {Info, ClusterScope, false, "access", false, true,
		"A setting that opens a strict default is in force."},
}

// Known reports whether mirror raises alerts of kind k.
func Known(k string) bool {
	_, ok := kinds[k]
	return ok
}

// NeedsAck reports whether an alert of kind k ends only with an acknowledgment.
func NeedsAck(k string) bool { return kinds[k].ack }

// Checks are the checks of the status endpoint, in the order of docs/concepts/12-alerts-and-metrics.md.
var Checks = []string{"serving", "integrity", "access", "feed", "upstreams", "storage", "database", "certificates",
	"update", "cluster"}

// CheckOf returns the check of the status endpoint of kind k.
func CheckOf(k string) string { return kinds[k].check }

// folds reports whether an event of kind k about s folds into the active alert of its key. A kind that is alone
// folds on a port other than the admin port: anyone can try a login there from many addresses, so an alert of each
// try would grow without a bound (docs/concepts/12-alerts-and-metrics.md, "Folding and limits").
func (k kind) folds(s Subject) bool {
	return !k.alone || s.Port != "" && s.Port != adminPort
}

// adminPort is the name of the admin port in a subject, as in the audit log.
const adminPort = "admin"
