// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package feed reads the malware feed: records in the OSV format (https://ossf.github.io/osv-schema/) from the OSV
// data export (https://google.github.io/osv.dev/data/), and answers whether a version is reported. It reports; the
// policy decides (docs/concepts/06-architecture.md).
//
// The export serves, per ecosystem, an all.zip archive of every record, one JSON file per record, and a
// modified_id.csv list. An update reads the list of each package type. The first update, and one that finds more
// than Options.MaxChanged changed records, reads the MAL records out of all.zip (archive.go); then it fetches each
// MAL record whose time in the list differs from the stored one. The export has no download of MAL records only.
package feed

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Limits of one record. Each is several times the largest value in any record of the OSV export of npm, PyPI, Go,
// crates.io, Maven, and NuGet on 2026-12-18, shown in parentheses. A record over a limit is refused, not cut.
const (
	// MaxRecordSize is the largest record in bytes (1,148,610: MAL-2026-16369, most of it a database_specific
	// block).
	MaxRecordSize = 4 << 20
	maxAffected   = 2048    // affected entries of one record (406)
	maxVersions   = 1 << 14 // versions of one affected entry (2,765)
	maxRanges     = 64      // ranges of one affected entry (4)
	maxEvents     = 512     // events of one range (78)
	maxAliases    = 256     // aliases of one record (20)
	maxIDLen      = 128     // bytes of an id (19)
	maxNameLen    = 1024    // bytes of a package name (213)
	maxVersionLen = 256     // bytes of a version (74)
)

// malPrefix starts the id of every record of the Malicious Packages database ("MAL" in the defined database
// prefixes of the OSV schema, https://ossf.github.io/osv-schema/#id-modified-fields).
const malPrefix = "MAL-"

// idPattern is the character set of an id and of an alias in the OSV schema
// (https://ossf.github.io/osv-schema/#character-set-constraints).
var idPattern = regexp.MustCompile(`^[a-zA-Z0-9:_.-]+$`)

// Record is the part of one OSV record that the feed uses. Fields the feed does not use, such as summary, details,
// and every database_specific block, are checked as JSON and dropped.
type Record struct {
	ID        string
	Modified  time.Time
	Published time.Time // zero when the record has none
	Withdrawn time.Time // zero when the record has none
	Aliases   []string
	Affected  []Affected
}

// Affected is one element of the affected list. Ecosystem and Name are empty when the element has no package,
// which the schema allows for an element with GIT ranges only.
//
// Err is set when the element names a package but another part of it does not parse. Versions and Ranges are then
// empty, and every entry for the package answers NotEvaluated: the package stays blocked until a person reads the
// record. Err names the record id and the element index.
type Affected struct {
	Ecosystem string
	Name      string
	Versions  []string
	Ranges    []Range
	Err       error
}

// ParseRecord reads one OSV record of at most MaxRecordSize bytes. It refuses invalid JSON and UTF-8, duplicate keys,
// nesting deeper than 32 levels, a wrong type for a field it reads, a list over its limit, an id outside the
// character set of the schema, a time that is not RFC 3339 in UTC, a schema version with a major number other than
// 1, and an affected element that is not an object, whose package does not parse, or that has no package and does
// not parse. Any other error inside an affected element with a valid package sets Affected.Err and keeps the record.
//
// A refused record may report a package nobody can name. The caller must count a refused record whose id it knows
// to start with "MAL-" as a failed feed read, so that the policy blocks with feed-unavailable, and never skip it.
//
// Fields the record has and the feed does not know are allowed: the schema lets a reader of version 1.x skip fields
// added in a later minor version (https://ossf.github.io/osv-schema/#schema_version-field).
func ParseRecord(data []byte) (*Record, error) {
	r := &Record{}
	if err := r.parse(data); err != nil {
		if r.ID != "" {
			return nil, fmt.Errorf("feed: record %s: %w", r.ID, err)
		}
		return nil, fmt.Errorf("feed: record: %w", err)
	}
	return r, nil
}

func (r *Record) parse(data []byte) error {
	if len(data) > MaxRecordSize {
		return fmt.Errorf("has %d bytes, the limit is %d", len(data), MaxRecordSize)
	}
	if err := checkJSON(data); err != nil {
		return err
	}
	root, err := decodeObject(data, "record")
	if err != nil {
		return err
	}
	if err := checkSchemaVersion(root); err != nil {
		return err
	}
	if r.ID, err = parseID(root); err != nil {
		return err
	}
	if err := r.parseTimes(root); err != nil {
		return err
	}
	if r.Aliases, err = parseAliases(root); err != nil {
		return err
	}
	return r.parseAffectedList(root)
}

// parseAffectedList reads the affected elements. An element that is not an object, whose package does not parse,
// or that has no package and does not parse refuses the record: it may name a package that the report then misses.
// An element with a valid package and any other error keeps the package with Err set.
func (r *Record) parseAffectedList(root object) error {
	items, err := root.list("affected", "record", maxAffected)
	if err != nil {
		return err
	}
	for i, raw := range items {
		field := fmt.Sprintf("affected[%d]", i)
		o, err := decodeObject(raw, field)
		if err != nil {
			return err
		}
		var a Affected
		if err := a.parsePackage(o, field); err != nil {
			return err
		}
		if err := a.parseVersions(o, field); err != nil {
			if a.Name == "" {
				return err
			}
			a = Affected{Ecosystem: a.Ecosystem, Name: a.Name, Err: fmt.Errorf("feed: record %s: %w", r.ID, err)}
		}
		r.Affected = append(r.Affected, a)
	}
	return nil
}

// checkSchemaVersion refuses a record of another major version of the schema: only minor and patch versions promise
// to keep the meaning of the fields. A record without the field is version 1.0.0.
func checkSchemaVersion(root object) error {
	v, ok, err := root.str("schema_version", "record")
	if err != nil || !ok {
		return err
	}
	major, _, _ := strings.Cut(v, ".")
	if major != "1" {
		return errors.New("has a schema version other than 1.x")
	}
	return nil
}

func parseID(root object) (string, error) {
	id, ok, err := root.str("id", "record")
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("has no id")
	}
	if err := checkID(id); err != nil {
		return "", fmt.Errorf("id %w", err)
	}
	return id, nil
}

// checkID refuses an id outside the character set of the schema. "." and ".." match the set and are refused too,
// because a caller builds the URL of a record from its id.
func checkID(id string) error {
	if len(id) > maxIDLen {
		return fmt.Errorf("is longer than %d bytes", maxIDLen)
	}
	if !idPattern.MatchString(id) || id == "." || id == ".." {
		return errors.New("has a character outside the OSV id set")
	}
	return nil
}

func (r *Record) parseTimes(root object) error {
	fields := []struct {
		key      string
		dst      *time.Time
		required bool
	}{
		{"modified", &r.Modified, true},
		{"published", &r.Published, false},
		{"withdrawn", &r.Withdrawn, false},
	}
	for _, f := range fields {
		s, ok, err := root.str(f.key, "record")
		if err != nil {
			return err
		}
		if !ok {
			if f.required {
				return fmt.Errorf("has no %s time", f.key)
			}
			continue
		}
		if *f.dst, err = parseTime(s); err != nil {
			return fmt.Errorf("record.%s %w", f.key, err)
		}
	}
	return nil
}

// parseTime reads a time in RFC 3339 that ends in "Z", the form the schema requires for modified, published, and
// withdrawn (https://ossf.github.io/osv-schema/#modified-field).
func parseTime(s string) (time.Time, error) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, errors.New("is not a time in UTC")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, errors.New("is not an RFC 3339 time")
	}
	return t, nil
}

func parseAliases(root object) ([]string, error) {
	aliases, err := root.strings("aliases", "record", maxAliases, maxIDLen)
	if err != nil {
		return nil, err
	}
	for i, a := range aliases {
		if err := checkID(a); err != nil {
			return nil, fmt.Errorf("record.aliases[%d] %w", i, err)
		}
	}
	return aliases, nil
}

// parseVersions reads the versions and ranges of an affected element.
func (a *Affected) parseVersions(o object, field string) error {
	var err error
	if a.Versions, err = o.strings("versions", field, maxVersions, maxVersionLen); err != nil {
		return err
	}
	ranges, err := o.list("ranges", field, maxRanges)
	if err != nil {
		return err
	}
	for i, raw := range ranges {
		rg, err := parseRange(raw, fmt.Sprintf("%s.ranges[%d]", field, i))
		if err != nil {
			return err
		}
		a.Ranges = append(a.Ranges, rg)
	}
	return nil
}

// parsePackage reads the package object. The schema requires both ecosystem and name when the object is there
// (https://ossf.github.io/osv-schema/#affectedpackage-field).
func (a *Affected) parsePackage(o object, field string) error {
	raw, ok := o["package"]
	if !ok {
		return nil
	}
	field += ".package"
	p, err := decodeObject(raw, field)
	if err != nil {
		return err
	}
	eco, okEco, err := p.str("ecosystem", field)
	if err != nil {
		return err
	}
	name, okName, err := p.str("name", field)
	if err != nil {
		return err
	}
	if !okEco || !okName {
		return fmt.Errorf("%s needs both ecosystem and name", field)
	}
	if err := checkText(eco, maxNameLen); err != nil {
		return fmt.Errorf("%s.ecosystem %w", field, err)
	}
	if err := checkText(name, maxNameLen); err != nil {
		return fmt.Errorf("%s.name %w", field, err)
	}
	a.Ecosystem, a.Name = eco, name
	return nil
}
