// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"slices"
	"strings"
	"time"
)

// packageTypes maps an OSV ecosystem (https://ossf.github.io/osv-schema/#affectedpackage-field) to the package type
// of mirror, the word in `/<type>/<name>/`. OCI has no OSV ecosystem. The Linux distribution ecosystems are not
// mapped: OSV names the source package of one distribution release, while a mirror of the type apt, rpm, apk, or
// pacman serves binary packages and does not say which distribution it serves.
var packageTypes = map[string]string{
	"Go":        "go",
	"PyPI":      "pypi",
	"npm":       "npm",
	"crates.io": "cargo",
	"Maven":     "maven",
	"NuGet":     "nuget",
}

// PackageType returns the package type of mirror for an OSV ecosystem, and false when mirror has none. "Maven" may
// carry the URL of another repository after a colon; every Maven ecosystem maps to maven, so a report on a package
// from another repository also blocks the same coordinates on every Maven mirror.
func PackageType(ecosystem string) (string, bool) {
	if strings.HasPrefix(ecosystem, "Maven:") {
		ecosystem = "Maven"
	}
	t, ok := packageTypes[ecosystem]
	return t, ok
}

// Entry is one package of a malware report: the versions the feed reports for it.
//
// Name is the package name as the record writes it. Matching a request to it is the job of the adapter of the
// package type, which knows how its names are normalized (PyPI writes normalized names, NuGet compares without
// regard to case). The name "*" stands for every package of the type
// (https://ossf.github.io/osv-schema/#affectedpackage-field).
type Entry struct {
	ID        string // the record id, "MAL-..."
	Type      string // package type of mirror, see PackageType
	Ecosystem string // the OSV ecosystem as the record writes it
	Name      string
	Versions  []string // versions as the record writes them
	Ranges    []Range
	Modified  time.Time
	// Err is set when the affected element of this package did not parse; see Affected.Err.
	Err error
}

// Malware returns the entries of a malware report: one per affected package whose ecosystem has a package type of
// mirror. It returns none for a record whose id does not start with "MAL-", because only the Malicious Packages
// database reports malware; vulnerabilities are out of scope (docs/concepts/01-overview.md). A withdrawn record is
// no longer a report from its withdrawn time on; before that time it still is.
func (r *Record) Malware(now time.Time) []Entry {
	if !strings.HasPrefix(r.ID, malPrefix) {
		return nil
	}
	if !r.Withdrawn.IsZero() && !now.Before(r.Withdrawn) {
		return nil
	}
	var out []Entry
	for _, a := range r.Affected {
		t, ok := PackageType(a.Ecosystem)
		if !ok {
			continue
		}
		out = append(out, Entry{
			ID: r.ID, Type: t, Ecosystem: a.Ecosystem, Name: a.Name,
			Versions: a.Versions, Ranges: a.Ranges, Modified: r.Modified, Err: a.Err,
		})
	}
	return out
}

// Status is the answer to "is this version reported".
type Status uint8

const (
	// NotReported means no listed version equals the version and every range was evaluated without a match.
	NotReported Status = iota + 1
	// Reported means a listed version equals the version, or a range contains it.
	Reported
	// NotEvaluated means nothing reported the version, and the entry could not rule it out: a version or a range
	// could not be evaluated, or the element of the entry did not parse. The policy treats it as Reported: an
	// unknown answer is a block.
	NotEvaluated
)

// Check answers whether version is reported by e. The caller passes the version as the client of the package type
// asked for it, without normalizing it: "v1.2.3" for Go, "1.0" for NuGet or PyPI.
//
// A listed version reports the version when the bytes are equal, or when both parse and their keys under the rules
// of the package type are equal (versionKey): Go without the leading "v", SemVer without build metadata, the
// normalized NuGet and PEP 440 forms, Maven numbers without trailing zeros. When either does not parse, the entry
// cannot rule out the version and the answer is at least NotEvaluated.
//
// A range that starts at "0" and has no end reports every version, whatever its type. Other SEMVER ranges are
// evaluated by SemVer 2.0.0 precedence when every version in them parses; for Go the leading "v" is dropped first.
// ECOSYSTEM ranges, GIT ranges, and SEMVER ranges with a version that does not parse give NotEvaluated, because their
// order is the ecosystem's own and this package does not implement it. An entry without versions and ranges, and an
// entry whose element did not parse, give NotEvaluated for every version.
func (e *Entry) Check(version string) Status {
	if e.Err != nil || len(e.Versions) == 0 && len(e.Ranges) == 0 {
		return NotEvaluated
	}
	status := e.checkList(version)
	if status == Reported {
		return Reported
	}
	if e.Type == "go" {
		version = strings.TrimPrefix(version, "v")
	}
	for _, rg := range e.Ranges {
		if rg.coversAll() {
			return Reported
		}
		if rg.Type != RangeSemver {
			status = NotEvaluated
			continue
		}
		affected, err := rg.semverAffected(version)
		switch {
		case err != nil:
			status = NotEvaluated
		case affected:
			return Reported
		}
	}
	return status
}

// checkList compares version with the listed versions.
func (e *Entry) checkList(version string) Status {
	if slices.Contains(e.Versions, version) {
		return Reported
	}
	asked, okAsked := versionKey(e.Type, version)
	status := NotReported
	for _, listed := range e.Versions {
		key, ok := versionKey(e.Type, listed)
		switch {
		case !ok || !okAsked:
			status = NotEvaluated
		case key == asked:
			return Reported
		}
	}
	return status
}
