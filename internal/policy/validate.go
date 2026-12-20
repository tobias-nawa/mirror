// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	errNoGlobalCooldown = errors.New("global cooldown not set")
	errUnknownType      = errors.New("unknown package type")
	errNegative         = errors.New("negative duration")
	errFraction         = errors.New("cooldown is not a whole number of seconds")
	errNoCooldownType   = errors.New("the package type has no cooldown")
	errScriptsValue     = errors.New("unknown install scripts value")
	errScriptsType      = errors.New("install scripts is an npm setting")
	errNoEnd            = errors.New("dry run without an end time")
	errNeverReason      = errors.New("dry run without an end needs a reason")
	errBothEnds         = errors.New("dry run with an end time and the value never")
	errEmptyName        = errors.New("empty package name")
	errEmptyVersion     = errors.New("empty version")
	errEmptyField       = errors.New("empty owner or reason")
	errNoExpiry         = errors.New("no expiry time")
	errPrefix           = errors.New("a name prefix is only allowed in a deny entry or a private namespace")
	errStar             = errors.New(`"*" is only allowed at the end of a name prefix`)
	errPrefixVersion    = errors.New("a name prefix cannot name a version")
	errDuplicate        = errors.New("package named twice")
	errVersionStar      = errors.New(`a version cannot hold "*": there are no version ranges`)
	errExternalType     = errors.New("external sources can be allowed on an npm or Cargo mirror only")
)

// The names of the levels and lists in error messages. Slices, not maps, so the first error found is always the
// same one.
var (
	levelNames = []string{"global", "package type", "mirror"}
	grantNames = []string{"exemption", "malware release"}
)

// validate checks every value Merge reads. A value that is missing, out of range, or does not fit the rules of the
// policy model makes the whole policy unreadable, so no request is decided on a part of it.
func validate(l Layers) error {
	if l.Global.Cooldown == nil {
		return errNoGlobalCooldown
	}
	checks := []func(Layers) error{validateDurations, validateDryRuns, validateScripts, validateExternal,
		validateEntries, validateGrants, validateNamespaces, validatePackages}
	for _, check := range checks {
		if err := check(l); err != nil {
			return err
		}
	}
	return nil
}

func validateDurations(l Layers) error {
	if l.Type.Kind == TypeUnknown || l.Type.Kind > TypeCargo {
		return errUnknownType
	}
	if l.Global.FeedMaxAge < 0 {
		return fmt.Errorf("global: %w", errNegative)
	}
	for i, d := range []*time.Duration{l.Global.Cooldown, l.Type.Cooldown, l.Mirror.Cooldown} {
		if err := checkCooldown(d); err != nil {
			return fmt.Errorf("%s cooldown: %w", levelNames[i], err)
		}
	}
	if l.Type.Kind != TypeWithoutCooldown {
		return nil
	}
	if l.Type.Cooldown != nil || l.Mirror.Cooldown != nil {
		return errNoCooldownType
	}
	for _, p := range l.Packages {
		if p.Cooldown != nil {
			return errNoCooldownType
		}
	}
	return nil
}

// checkCooldown rejects a negative cooldown and one with a fraction of a second: the age is counted in seconds.
func checkCooldown(d *time.Duration) error {
	switch {
	case d == nil:
		return nil
	case *d < 0:
		return errNegative
	case *d%time.Second != 0:
		return errFraction
	}
	return nil
}

func validateDryRuns(l Layers) error {
	for i, d := range []*DryRun{l.Global.DryRun, l.Type.DryRun, l.Mirror.DryRun} {
		if err := checkDryRun(d); err != nil {
			return fmt.Errorf("%s dry run: %w", levelNames[i], err)
		}
	}
	return nil
}

func checkDryRun(d *DryRun) error {
	switch {
	case d == nil || !d.On:
		return nil
	case d.Never && !d.Until.IsZero():
		return errBothEnds
	case d.Never && strings.TrimSpace(d.Reason) == "":
		return errNeverReason
	case !d.Never && d.Until.IsZero():
		return errNoEnd
	}
	return nil
}

func validateScripts(l Layers) error {
	for _, s := range []InstallScripts{l.Type.InstallScripts, l.Mirror.InstallScripts} {
		if s > ScriptsBlock {
			return errScriptsValue
		}
		if s != ScriptsUnset && l.Type.Kind != TypeNPM {
			return errScriptsType
		}
	}
	return nil
}

// validateExternal checks policy.external_sources = "allow": it opens a strict default, so it needs its reason and
// its owner (decision 0029), and it exists for the package types with check 5 only (decision 0044).
func validateExternal(l Layers) error {
	o := l.Mirror.AllowExternalSources
	switch {
	case o == nil:
		return nil
	case !l.Type.Kind.hasCheckFive():
		return errExternalType
	case strings.TrimSpace(o.Owner) == "" || strings.TrimSpace(o.Reason) == "":
		return fmt.Errorf("external sources: %w", errEmptyField)
	}
	return nil
}

func validateEntries(l Layers) error {
	lists := []struct {
		name  string
		items []Entry
		deny  bool
	}{
		{"package type deny", l.Type.Deny, true},
		{"mirror deny", l.Mirror.Deny, true},
		{"package type allow", l.Type.Allow, false},
		{"mirror allow", l.Mirror.Allow, false},
	}
	for _, list := range lists {
		for i, e := range list.items {
			if err := checkEntry(e, list.deny); err != nil {
				return fmt.Errorf("%s entry %d: %w", list.name, i+1, err)
			}
		}
	}
	return nil
}

func checkEntry(e Entry, deny bool) error {
	if strings.TrimSpace(e.Reason) == "" {
		return errEmptyField
	}
	prefix, err := checkName(e.Package, deny)
	if err != nil {
		return err
	}
	if prefix && e.Version != "" {
		return errPrefixVersion
	}
	return nil
}

// checkName checks a package name or, where prefixOK is true, a name prefix with a trailing "*". It reports whether
// the name is a prefix.
func checkName(name string, prefixOK bool) (bool, error) {
	if name == "" {
		return false, errEmptyName
	}
	star := strings.IndexByte(name, '*')
	switch {
	case star < 0:
		return false, nil
	case !prefixOK:
		return false, errPrefix
	case star != len(name)-1:
		return false, errStar
	}
	return true, nil
}

func validateGrants(l Layers) error {
	for k, grants := range [][]Grant{l.Mirror.Exemptions, l.Mirror.MalwareReleases} {
		for i, g := range grants {
			if err := checkGrant(g); err != nil {
				return fmt.Errorf("%s %d: %w", grantNames[k], i+1, err)
			}
		}
	}
	return nil
}

func checkGrant(g Grant) error {
	if _, err := checkName(g.Package, false); err != nil {
		return err
	}
	switch {
	case g.Version == "":
		return errEmptyVersion
	case strings.TrimSpace(g.Owner) == "" || strings.TrimSpace(g.Reason) == "":
		return errEmptyField
	case g.Expires.IsZero():
		return errNoExpiry
	}
	return nil
}

func validateNamespaces(l Layers) error {
	for _, list := range [][]string{l.Type.PrivateNamespaces, l.Mirror.ServePrivateNamespaces} {
		for _, ns := range list {
			if _, err := checkName(ns, true); err != nil {
				return fmt.Errorf("private namespace %q: %w", ns, err)
			}
		}
	}
	return nil
}

// validatePackages rejects a package named twice: the effective cooldown would depend on the order of the list.
func validatePackages(l Layers) error {
	seen := map[string]bool{}
	for _, p := range l.Packages {
		if _, err := checkName(p.Package, false); err != nil {
			return fmt.Errorf("package level: %w", err)
		}
		if seen[p.Package] {
			return fmt.Errorf("package level %q: %w", p.Package, errDuplicate)
		}
		seen[p.Package] = true
		if err := checkCooldown(p.Cooldown); err != nil {
			return fmt.Errorf("package level %q cooldown: %w", p.Package, err)
		}
	}
	return nil
}
