// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"strings"
)

// EntryError is an entry that the rules of its package type refuse. Field names the member of the entry, and
// Message says what is wrong in a fixed text that quotes nothing of the entry, so an API can return it.
type EntryError struct {
	Field   string
	Message string
}

func (e *EntryError) Error() string { return e.Field + ": " + e.Message }

// errNoRules is an entry checked without the rules of its package type.
var errNoRules = errors.New("the package type has no name rule or no version rule")

// NormalizeEntry checks one deny entry (deny true) or allow entry by the rules of a package type, as Merge checks
// the entries of the config file, and returns it in the form the policy compares: the name normalized, and the
// version as its deny key or its exact key. An entry that the client of the package type can never ask for is
// refused, so an entry never blocks or lets through nothing (docs/concepts/04-policy-model.md, "Entries and
// exemptions").
func NormalizeEntry(norm Normalizer, denyKey, exactKey VersionKey, e Entry, deny bool) (Entry, error) {
	if norm == nil || denyKey == nil || exactKey == nil {
		return Entry{}, errNoRules
	}
	if strings.TrimSpace(e.Reason) == "" {
		return Entry{}, &EntryError{"reason", "a reason is required"}
	}
	prefix, err := checkName(e.Package, deny)
	switch {
	case errors.Is(err, errEmptyName):
		return Entry{}, &EntryError{"package", "a package name is required"}
	case errors.Is(err, errPrefix):
		return Entry{}, &EntryError{"package", "an allow entry names one package, never a name prefix"}
	case err != nil:
		return Entry{}, &EntryError{"package", `"*" is allowed only at the end of a name prefix`}
	case prefix && e.Version != "":
		return Entry{}, &EntryError{"version", "a name prefix names every version; leave the version out"}
	}
	out := Entry{Reason: e.Reason}
	if out.Package, err = normalizeName(norm, e.Package); err != nil {
		return Entry{}, &EntryError{"package", "the package type cannot read this name; write it as the client " +
			"of the package type does"}
	}
	key := exactKey
	if deny {
		key = denyKey
	}
	var errs []error
	if out.Version, errs = collectVersion(nil, key, e.Version); len(errs) != 0 {
		return Entry{}, &EntryError{"version", "the package type cannot read this version; write one exact " +
			"version as the client of the package type does, without a range"}
	}
	return out, nil
}

// WithEntries returns a copy of p with the deny and allow entries added to those of the config file, each checked
// and normalized as NormalizeEntry does. The entries of the file come first, so for an entry that both hold the
// one of the file counts (docs/concepts/07-configuration.md, "Which value wins"). One entry that does not fit
// fails the whole policy: the caller then decides with a nil policy, which blocks.
func (p *Policy) WithEntries(deny, allow []Entry) (*Policy, error) {
	if p == nil || !p.valid {
		return nil, errors.New("no valid policy to add entries to")
	}
	q := *p
	for _, list := range []struct {
		in   []Entry
		out  *[]Entry
		deny bool
	}{{deny, &q.deny, true}, {allow, &q.allow, false}} {
		added := make([]Entry, 0, len(list.in))
		for _, e := range list.in {
			n, err := NormalizeEntry(p.normalize, p.denyKey, p.exactKey, e, list.deny)
			if err != nil {
				return nil, err
			}
			added = append(added, n)
		}
		*list.out = concat(*list.out, added)
	}
	return &q, nil
}
