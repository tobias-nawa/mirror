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

// EntryAtError is an entry that WithEntries refused: the deny list or the allow list, and its index there.
type EntryAtError struct {
	Deny  bool
	Index int
	Err   error
}

func (e *EntryAtError) Error() string { return e.Err.Error() }

func (e *EntryAtError) Unwrap() error { return e.Err }

// WithEntries returns a copy of p with the deny and allow entries added to those of the config file, each checked
// and normalized as NormalizeEntry does. For an entry that both hold, the one of the file counts
// (docs/concepts/07-configuration.md, "Which value wins"): both decide the same. One entry that does not fit fails
// the whole policy with an *EntryAtError: the caller then decides with a nil policy, which blocks.
func (p *Policy) WithEntries(deny, allow []Entry) (*Policy, error) {
	if p == nil || !p.valid {
		return nil, errors.New("no valid policy to add entries to")
	}
	q := *p
	for _, list := range []struct {
		in   []Entry
		out  *entryIndex
		deny bool
	}{{deny, &q.deny, true}, {allow, &q.allow, false}} {
		added := make([]Entry, 0, len(list.in))
		for i, e := range list.in {
			n, err := NormalizeEntry(p.normalize, p.denyKey, p.exactKey, e, list.deny)
			if err != nil {
				return nil, &EntryAtError{Deny: list.deny, Index: i, Err: err}
			}
			added = append(added, n)
		}
		*list.out = list.out.with(added)
	}
	return &q, nil
}

// entryIndex holds deny or allow entries by their name in its normal form, so a decision looks up the entries of
// one name instead of reading all of them; only the name prefixes are read one by one.
type entryIndex struct {
	byName   map[string][]Entry
	prefixes []Entry
}

// with returns a new index with the entries of x and add. x stays as it is: a policy is shared by requests.
func (x entryIndex) with(add []Entry) entryIndex {
	out := entryIndex{byName: make(map[string][]Entry, len(x.byName)+len(add)), prefixes: concat(x.prefixes, nil)}
	for name, list := range x.byName {
		out.byName[name] = list
	}
	for _, e := range add {
		if strings.HasSuffix(e.Package, "*") {
			out.prefixes = append(out.prefixes, e)
			continue
		}
		out.byName[e.Package] = concat(out.byName[e.Package], []Entry{e})
	}
	return out
}

// any reports whether match holds for an entry that can name pkg: one for pkg itself or a name prefix.
func (x entryIndex) any(pkg string, match func(Entry) bool) bool {
	for _, e := range x.byName[pkg] {
		if match(e) {
			return true
		}
	}
	for _, e := range x.prefixes {
		if match(e) {
			return true
		}
	}
	return false
}
