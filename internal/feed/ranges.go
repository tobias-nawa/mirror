// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// RangeType is the type of a range: how its event versions are ordered
// (https://ossf.github.io/osv-schema/#affectedrangestype-field).
type RangeType uint8

const (
	// RangeSemver orders versions by SemVer 2.0.0 precedence (https://semver.org/#spec-item-11).
	RangeSemver RangeType = iota + 1
	// RangeEcosystem orders versions by the rules of the package ecosystem.
	RangeEcosystem
	// RangeGit orders Git commits by their history.
	RangeGit
)

var rangeTypes = map[string]RangeType{"SEMVER": RangeSemver, "ECOSYSTEM": RangeEcosystem, "GIT": RangeGit}

// EventKind is the kind of one event of a range (https://ossf.github.io/osv-schema/#affectedrangesevents-fields).
type EventKind uint8

const (
	// Introduced is the first affected version. "0" sorts before every version.
	Introduced EventKind = iota + 1
	// Fixed is the first version that is no longer affected.
	Fixed
	// LastAffected is the last affected version.
	LastAffected
	// Limit is an upper bound of the range. A version that contains "*" is infinity.
	Limit
)

var eventKinds = map[string]EventKind{
	"introduced": Introduced, "fixed": Fixed, "last_affected": LastAffected, "limit": Limit,
}

// Event is one event of a range, with its version as the record writes it.
type Event struct {
	Kind    EventKind
	Version string
}

// Range is one range of an affected entry, with its events in the order of the record.
type Range struct {
	Type   RangeType
	Events []Event
}

// parseRange reads one range. The schema requires a known type, at least one introduced event, one kind per event,
// fixed and last_affected not in the same range, and a repo for a GIT range.
func parseRange(raw json.RawMessage, field string) (Range, error) {
	var rg Range
	o, err := decodeObject(raw, field)
	if err != nil {
		return rg, err
	}
	typ, ok, err := o.str("type", field)
	if err != nil {
		return rg, err
	}
	if rg.Type = rangeTypes[typ]; !ok || rg.Type == 0 {
		return rg, fmt.Errorf("%s.type is missing or not SEMVER, ECOSYSTEM, or GIT", field)
	}
	if rg.Type == RangeGit {
		if _, ok, err := o.str("repo", field); err != nil || !ok {
			return rg, fmt.Errorf("%s is a GIT range without a repo string", field)
		}
	}
	items, err := o.list("events", field, maxEvents)
	if err != nil {
		return rg, err
	}
	for i, raw := range items {
		ev, err := parseEvent(raw, fmt.Sprintf("%s.events[%d]", field, i))
		if err != nil {
			return rg, err
		}
		rg.Events = append(rg.Events, ev)
	}
	return rg, checkEvents(rg.Events, field)
}

func parseEvent(raw json.RawMessage, field string) (Event, error) {
	o, err := decodeObject(raw, field)
	if err != nil {
		return Event{}, err
	}
	if len(o) != 1 {
		return Event{}, fmt.Errorf("%s has %d members, want exactly one", field, len(o))
	}
	var key string
	for k := range o {
		key = k
	}
	kind, known := eventKinds[key]
	if !known {
		return Event{}, fmt.Errorf("%s has an unknown event kind", field)
	}
	v, _, err := o.str(key, field)
	if err != nil {
		return Event{}, err
	}
	if err := checkText(v, maxVersionLen); err != nil {
		return Event{}, fmt.Errorf("%s.%s %w", field, key, err)
	}
	return Event{Kind: kind, Version: v}, nil
}

func checkEvents(events []Event, field string) error {
	has := func(k EventKind) bool {
		return slices.ContainsFunc(events, func(e Event) bool { return e.Kind == k })
	}
	if !has(Introduced) {
		return fmt.Errorf("%s has no introduced event", field)
	}
	if has(Fixed) && has(LastAffected) {
		return fmt.Errorf("%s has both fixed and last_affected events", field)
	}
	return nil
}

// coversAll reports whether a range affects every version whatever the ordering: it starts at "0" and nothing ends
// it. A limit that contains "*" is infinity, the same as no limit.
func (rg Range) coversAll() bool {
	zero := false
	for _, e := range rg.Events {
		switch {
		case e.Kind == Introduced && e.Version == "0":
			zero = true
		case e.Kind == Fixed, e.Kind == LastAffected:
			return false
		case e.Kind == Limit && !strings.Contains(e.Version, "*"):
			return false
		}
	}
	return zero
}

// errNotSemver is returned when a version of a SEMVER range or the version asked for is not SemVer 2.0.0.
var errNotSemver = errors.New("not a semantic version")

// semverAffected evaluates a SEMVER range for v with the algorithm of the schema
// (https://ossf.github.io/osv-schema/#evaluation). Any version that does not parse makes the range not evaluated.
func (rg Range) semverAffected(v string) (bool, error) {
	ver, ok := parseSemver(v)
	if !ok {
		return false, errNotSemver
	}
	points, fromZero, inLimit, err := rg.semverPoints(ver)
	if err != nil || !inLimit {
		return false, err
	}
	// "0" sorts before every version, so an introduced event at "0" comes first and sets the start value.
	affected := fromZero
	for _, p := range points {
		c := compareSemver(ver, p.ver)
		switch {
		case p.kind == Introduced && c >= 0:
			affected = true
		case p.kind == Fixed && c >= 0, p.kind == LastAffected && c > 0:
			affected = false
		}
	}
	return affected, nil
}

// semverPoint is a parsed introduced, fixed, or last_affected event.
type semverPoint struct {
	kind EventKind
	ver  semver
}

// semverPoints parses the events of a SEMVER range and sorts them as the schema's sorted(range.events) does. An
// introduced event at "0" is not in the list; fromZero reports it. inLimit says whether ver is below one of the
// limits; a range without a limit has the implicit limit "*".
func (rg Range) semverPoints(ver semver) (points []semverPoint, fromZero, inLimit bool, err error) {
	hasLimit := false
	for _, e := range rg.Events {
		switch {
		case e.Kind == Limit && strings.Contains(e.Version, "*"):
			hasLimit, inLimit = true, true
		case e.Kind == Introduced && e.Version == "0":
			fromZero = true
		default:
			sv, ok := parseSemver(e.Version)
			if !ok {
				return nil, false, false, errNotSemver
			}
			if e.Kind == Limit {
				hasLimit = true
				inLimit = inLimit || compareSemver(ver, sv) < 0
				continue
			}
			points = append(points, semverPoint{kind: e.Kind, ver: sv})
		}
	}
	slices.SortStableFunc(points, func(a, b semverPoint) int { return compareSemver(a.ver, b.ver) })
	return points, fromZero, inLimit || !hasLimit, nil
}
