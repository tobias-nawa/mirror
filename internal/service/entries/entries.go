// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package entries holds the rules of each package type and the deny and allow entries of the database as the core
// decides with them: the key that tells two entries apart, and the policy of a mirror with the entries added, built
// again only after a change (docs/concepts/04-policy-model.md, "Entries and exemptions"). It reads the database and
// writes nothing; the operations that add and remove entries are in package service.
package entries

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
	"github.com/tobias-nawa/mirror/internal/version"
)

// Rules are the rules of a package type that no setting changes: the kind of its policy, its name rule, and its
// version rules.
type Rules struct {
	Kind      policy.TypeKind
	Normalize policy.Normalizer
	DenyKey   policy.VersionKey
	ExactKey  policy.VersionKey
}

// byType holds the rules of every package type that has an adapter. A mirror of another type stops the start. The
// pairs are the ones policy.VersionKey names for each type.
var byType = map[string]Rules{
	"go":    {policy.TypeWithCooldown, policy.NormalizeGo, version.GoKey, version.GoKey},
	"npm":   {policy.TypeNPM, policy.NormalizeNPM, version.SemVerKey, version.SemVerKey},
	"pypi":  {policy.TypeWithCooldown, policy.NormalizePyPI, version.PEP440Key, version.PEP440Key},
	"cargo": {policy.TypeCargo, policy.NormalizeCargo, version.SemVerKey, version.SemVerKey},
	"maven": {policy.TypeWithCooldown, policy.NormalizeMaven, version.MavenKey, version.MavenExact},
	"nuget": {policy.TypeWithCooldown, policy.NormalizeNuGet, version.NuGetKey, version.NuGetKey},
	"rpm":   {policy.TypeWithoutCooldown, policy.NormalizeRPM, version.RPMKey, version.RPMKey},
}

// RulesOf returns the rules of the package type typ; false when no adapter serves it.
func RulesOf(typ string) (Rules, bool) {
	r, ok := byType[typ]
	return r, ok
}

// Key is what two entries of one list share when they decide the same: the level, the scope, the name in its
// normal form, and the version as its key. It returns the entry in the form the policy compares, or the error of
// policy.NormalizeEntry for an entry that the rules refuse.
func Key(r Rules, list store.EntryList, level, scope string, e policy.Entry) (string, policy.Entry, error) {
	n, err := policy.NormalizeEntry(r.Normalize, r.DenyKey, r.ExactKey, e, list == store.DenyEntries)
	if err != nil {
		return "", policy.Entry{}, err
	}
	return strings.Join([]string{level, scope, n.Package, n.Version}, "\x00"), n, nil
}

// Source is where the entries and the exemptions come from; a *store.Store is one.
type Source interface {
	EntryChanges() int64
	PolicyEntries(ctx context.Context, list store.EntryList, ofType, mirror string) ([]store.PolicyEntry, error)
	Exemptions(ctx context.Context, mirror string) ([]store.Exemption, error)
	MalwareReleases(ctx context.Context, mirror string) ([]store.MalwareRelease, error)
}

// BadEntry is an entry of the database that the policy of a mirror cannot take: the rules of the package type
// refuse it, or it was added on the mirror when the mirror had another package type. The mirror then blocks every
// version until the entry is removed. The text names the list and the id, never the entry: the name is client text.
type BadEntry struct {
	List store.EntryList
	// Exemption marks an exemption of the database in place of an entry of List, and Release a release.
	Exemption, Release bool
	ID                 int64
	Why                string
}

func (e *BadEntry) Error() string {
	switch {
	case e.Exemption:
		return fmt.Sprintf("exemption %d %s", e.ID, e.Why)
	case e.Release:
		return fmt.Sprintf("malware release %d %s", e.ID, e.Why)
	}
	return fmt.Sprintf("%s entry %d %s", listName(e.List), e.ID, e.Why)
}

func listName(l store.EntryList) string {
	if l == store.AllowEntries {
		return "allow"
	}
	return "deny"
}

// Mirror is the policy of one mirror with the entries of the database. A reload builds a new Mirror, so the policy
// of a changed config file never meets the entries read for the old one.
type Mirror struct {
	name, typ string
	file      *policy.Policy
	last      atomic.Pointer[built]
}

// built is a policy and the count of entry changes it was built at. pol is nil when an entry is bad.
type built struct {
	changes int64
	pol     *policy.Policy
	bad     *BadEntry
}

// NewMirror returns the policy of the mirror name of package type typ, with file the policy of the config file.
func NewMirror(name, typ string, file *policy.Policy) *Mirror {
	return &Mirror{name: name, typ: typ, file: file}
}

// File returns the policy of the config file alone, for database.ignore_settings.
func (m *Mirror) File() *policy.Policy { return m.file }

// Policy returns the policy of the mirror with the deny and allow entries and the exemptions of src added. It reads
// them only when src counts a change since the last build, so a request reads nothing while nothing changed, and a
// change is in force from the request after its commit. An exemption that ended before now is left out: it never
// starts again, and Decide compares the expiry of the others with the time of each request. A bad entry gives a nil
// policy, which blocks, and the *BadEntry; a new build calls report with it once. An error is a read that failed:
// nothing is kept, and the next request reads again.
func (m *Mirror) Policy(ctx context.Context, src Source, now time.Time, report func(*BadEntry)) (*policy.Policy,
	*BadEntry, error) {
	changes := src.EntryChanges()
	if b := m.last.Load(); b != nil && b.changes == changes {
		return b.pol, b.bad, nil
	}
	b, err := m.build(ctx, src, now)
	if err != nil {
		return nil, nil, err
	}
	b.changes = changes
	m.last.Store(b)
	if b.bad != nil && report != nil {
		report(b.bad)
	}
	return b.pol, b.bad, nil
}

func (m *Mirror) build(ctx context.Context, src Source, now time.Time) (*built, error) {
	var lists [2][]policy.Entry
	var ids [2][]store.PolicyEntry
	for i, list := range []store.EntryList{store.DenyEntries, store.AllowEntries} {
		rows, err := src.PolicyEntries(ctx, list, m.typ, m.name)
		if err != nil {
			return nil, err
		}
		for _, e := range rows {
			if e.Type != m.typ {
				return &built{bad: &BadEntry{List: list, ID: e.ID, Why: "was added for another package type"}}, nil
			}
			lists[i] = append(lists[i], policy.Entry{Package: e.Package, Version: e.Version, Reason: e.Reason})
		}
		ids[i] = rows
	}
	grants, ex, err := m.exemptions(ctx, src, now)
	if err != nil {
		return nil, err
	}
	released, rel, err := m.releases(ctx, src, now)
	if err != nil {
		return nil, err
	}
	if len(lists[0])+len(lists[1])+len(grants)+len(released) == 0 {
		return &built{pol: m.file}, nil
	}
	p, err := m.file.WithEntries(lists[0], lists[1])
	if err == nil {
		if bad := addGrants(&p, grants, released, ex, rel); bad != nil {
			return &built{bad: bad}, nil
		}
	}
	var at *policy.EntryAtError
	switch {
	case err == nil:
		return &built{pol: p}, nil
	case errors.As(err, &at):
		list, i := store.DenyEntries, 0
		if !at.Deny {
			list, i = store.AllowEntries, 1
		}
		return &built{bad: &BadEntry{List: list, ID: ids[i][at.Index].ID,
			Why: "does not fit the rules of its package type"}}, nil
	}
	// The policy of the file is not valid: the start refuses such a mirror, so this is no fault of an entry.
	return nil, fmt.Errorf("add the entries to the policy of mirror %s: %w", m.name, err)
}

// exemptions returns the exemptions of the mirror that are active at now, as grants and as rows. An exemption
// granted when the mirror had another package type is left out: an exemption only lets more through, so leaving it
// out blocks more, and the rules of another type never read it.
func (m *Mirror) exemptions(ctx context.Context, src Source, now time.Time) ([]policy.Grant, []store.Exemption,
	error) {
	rows, err := src.Exemptions(ctx, m.name)
	if err != nil {
		return nil, nil, err
	}
	var grants []policy.Grant
	var kept []store.Exemption
	for _, e := range rows {
		if e.Type != m.typ || !now.Before(e.Expires) {
			continue
		}
		grants = append(grants, policy.Grant{Package: e.Package, Version: e.Version, Owner: e.Owner,
			Reason: e.Reason, Expires: e.Expires})
		kept = append(kept, e)
	}
	return grants, kept, nil
}

// releases returns the releases of the mirror that are active at now, as grants and as rows, by the rule of
// exemptions.
func (m *Mirror) releases(ctx context.Context, src Source, now time.Time) ([]policy.Grant, []store.MalwareRelease,
	error) {
	rows, err := src.MalwareReleases(ctx, m.name)
	if err != nil {
		return nil, nil, err
	}
	var grants []policy.Grant
	var kept []store.MalwareRelease
	for _, r := range rows {
		if r.Type != m.typ || !now.Before(r.Expires) {
			continue
		}
		grants = append(grants, policy.Grant{Package: r.Package, Version: r.Version, Owner: r.Owner,
			Reason: r.Reason, Expires: r.Expires, Reports: r.Reports})
		kept = append(kept, r)
	}
	return grants, kept, nil
}

// addGrants adds the exemptions and the releases to *p. It returns the first that does not fit the rules of the
// package type, and then leaves *p as it was.
func addGrants(p **policy.Policy, grants, released []policy.Grant, ex []store.Exemption,
	rel []store.MalwareRelease) *BadEntry {
	q := *p
	var at *policy.EntryAtError
	if len(grants) != 0 {
		next, err := q.WithExemptions(grants)
		if errors.As(err, &at) {
			return &BadEntry{Exemption: true, ID: ex[at.Index].ID, Why: "does not fit the rules of its package type"}
		}
		q = next
	}
	if len(released) != 0 {
		next, err := q.WithReleases(released)
		if errors.As(err, &at) {
			return &BadEntry{Release: true, ID: rel[at.Index].ID, Why: "does not fit the rules of its package type"}
		}
		q = next
	}
	*p = q
	return nil
}

// CheckTypes refuses a config whose mirrors, by name and package type in mirrors, differ in type from the entries
// that were added on them: an entry is never read by the rules of another type, and a deny entry is never dropped
// without a word. The error names the entries to remove first. Entries on a mirror that the config does not hold
// are inactive and stay; they are in force again when a mirror of that name and type comes back.
func CheckTypes(ctx context.Context, src Source, mirrors map[string]string) error {
	var wrong []string
	for _, list := range []store.EntryList{store.DenyEntries, store.AllowEntries} {
		rows, err := src.PolicyEntries(ctx, list, "", "")
		if err != nil {
			return fmt.Errorf("read the %s entries of the database: %w", listName(list), err)
		}
		for _, e := range rows {
			if typ, ok := mirrors[e.Scope]; ok && e.Level == store.LevelMirror && e.Type != typ {
				wrong = append(wrong, fmt.Sprintf("%s entry %d on mirror %s (type %s, the mirror is %s)",
					listName(list), e.ID, e.Scope, e.Type, typ))
			}
		}
	}
	if len(wrong) == 0 {
		return nil
	}
	slices.Sort(wrong)
	return &TypeError{Entries: wrong}
}

// TypeError is the answer of CheckTypes for entries of another package type than their mirror. Entries names each
// entry by its list, id, mirror, and types.
type TypeError struct {
	Entries []string
}

func (e *TypeError) Error() string {
	return "the package type of a mirror changed, and entries of the database were added for the old type: " +
		strings.Join(e.Entries, "; ") + ". Remove them first with deleteDenyEntry or deleteAllowEntry, or keep " +
		"the type of the mirror"
}
