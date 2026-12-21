// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"slices"
)

// NormalizeGrant checks one exemption by the rules of a package type, as Merge checks the exemptions of the config
// file, and returns it in the form the policy compares: the name normalized and the version as its exact key. An
// exemption names one package and one exact version (docs/concepts/04-policy-model.md, "Entries and exemptions");
// a name or a version the client never sends is refused, so an exemption never lets through nothing.
func NormalizeGrant(norm Normalizer, exactKey VersionKey, g Grant) (Grant, error) {
	if norm == nil || exactKey == nil {
		return Grant{}, errNoRules
	}
	switch _, err := checkName(g.Package, false); {
	case errors.Is(err, errEmptyName):
		return Grant{}, &EntryError{"package", "a package name is required"}
	case err != nil:
		return Grant{}, &EntryError{"package", "an exemption names one package, never a name prefix"}
	}
	switch err := checkGrant(g); {
	case errors.Is(err, errEmptyVersion):
		return Grant{}, &EntryError{"version", "an exemption names one exact version"}
	case errors.Is(err, errEmptyField):
		return Grant{}, &EntryError{"reason", "an owner and a reason are required"}
	case err != nil:
		return Grant{}, &EntryError{"expires", "an expiry time is required"}
	}
	out := g
	var err error
	if out.Package, err = normalizeName(norm, g.Package); err != nil {
		return Grant{}, &EntryError{"package", "the package type cannot read this name; write it as the client " +
			"of the package type does"}
	}
	var errs []error
	if out.Version, errs = collectVersion(nil, exactKey, g.Version); len(errs) != 0 {
		return Grant{}, &EntryError{"version", "the package type cannot read this version; write one exact " +
			"version as the client of the package type does, without a range or a tag"}
	}
	return out, nil
}

// WithExemptions returns a copy of p with the exemptions of the database added to those of the config file, each
// checked and normalized as NormalizeGrant does. An expired one is kept: Decide compares the expiry with the time of
// each request, so an exemption stops at its end without a rebuild. One exemption that does not fit fails the whole
// policy with an *EntryAtError whose Index is its position: the caller then decides with a nil policy, which blocks.
func (p *Policy) WithExemptions(grants []Grant) (*Policy, error) {
	return p.withGrants(grants, false)
}

// WithReleases returns a copy of p with the releases of the database added to those of the config file, as
// WithExemptions does for exemptions. A release decides only while policy.allow_malware_release is on, and only
// for the reports it names: one that names none fails the policy, as it would answer every report.
func (p *Policy) WithReleases(grants []Grant) (*Policy, error) {
	return p.withGrants(grants, true)
}

func (p *Policy) withGrants(grants []Grant, releases bool) (*Policy, error) {
	if p == nil || !p.valid {
		return nil, errors.New("no valid policy to add exemptions or releases to")
	}
	q := *p
	q.exemptions, q.releases = concat(p.exemptions, nil), concat(p.releases, nil)
	for i, g := range grants {
		n, err := NormalizeGrant(p.normalize, p.exactKey, g)
		if err == nil && releases && len(g.Reports) == 0 {
			err = &EntryError{"reports", "a release names the feed reports it answers"}
		}
		if err != nil {
			return nil, &EntryAtError{Index: i, Err: err}
		}
		n.Reports = slices.Clone(g.Reports)
		if releases {
			q.releases = append(q.releases, n)
			continue
		}
		q.exemptions = append(q.exemptions, n)
	}
	return &q, nil
}
