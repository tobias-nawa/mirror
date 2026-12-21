// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import "time"

// TypeKind holds the rules of a package type that no setting changes. The zero value is unknown and makes Merge fail.
type TypeKind uint8

// The kinds of package types.
const (
	TypeUnknown TypeKind = iota
	// TypeNPM has a cooldown, the install script check, and the external source check (check 5).
	TypeNPM
	// TypeWithCooldown is every other package type with a cooldown and without check 5: Go modules, PyPI, Maven,
	// NuGet.
	TypeWithCooldown
	// TypeWithoutCooldown is the Linux distribution packages. Decision 0005 fixes their cooldown at none.
	TypeWithoutCooldown
	// TypeCargo has a cooldown and the external source check (check 5).
	TypeCargo
	// TypeOCI has a cooldown that holds back a moved tag, and no publish time: its walk ends after check 4, and
	// the adapter reads the cooldown through TagCooldown (decision 0081).
	TypeOCI
)

// hasCheckFive reports whether check 5 runs for the package type: npm and Cargo (docs/concepts/04-policy-model.md).
func (k TypeKind) hasCheckFive() bool { return k == TypeNPM || k == TypeCargo }

// InstallScripts is the setting policy.install_scripts of npm. The zero value is not set on that level.
type InstallScripts uint8

// The values of policy.install_scripts.
const (
	ScriptsUnset InstallScripts = iota
	ScriptsFlag
	ScriptsBlock
)

// DryRun is the setting policy.dry_run with policy.dry_run_until on one level.
type DryRun struct {
	On bool
	// Until is the end time. From that time the mirror blocks as with dry run off.
	Until time.Time
	// Never is the value "never" of policy.dry_run_until: a dry run without an end, which needs a reason.
	Never  bool
	Reason string
}

// Opening is the reason and the owner of a setting that opens a strict default (decision 0029). Both are required.
type Opening struct {
	Reason string
	Owner  string
}

// Entry is a deny entry or an allow entry.
type Entry struct {
	// Package is a package name. A deny entry can name a prefix with a trailing "*" instead.
	Package string
	// Version is one exact version, or empty for every version of the package.
	Version string
	Reason  string
}

// Grant is an exemption or a release of a reported version: one exact version on one mirror until Expires.
type Grant struct {
	Package string
	Version string
	Owner   string
	Reason  string
	Expires time.Time
}

// Global holds the settings of the global level.
type Global struct {
	// Cooldown is required: nil makes Merge fail, so a forgotten value never turns the cooldown off.
	Cooldown            *time.Duration
	DryRun              *DryRun
	AllowMalwareRelease bool
	// FeedMaxAge is feed.max_age.
	FeedMaxAge time.Duration
}

// TypeLayer holds the settings and entries of the package type of the mirror.
type TypeLayer struct {
	Kind TypeKind
	// Normalize is the name rule of the package type. Merge applies it to every name in the layers and refuses the
	// policy when it refuses a name; Decide refuses a name it would change. Nil makes Merge fail.
	Normalize Normalizer
	// DenyKey and ExactKey are the version rules of the package type. Merge turns every version in a deny entry
	// into its deny key and every version in an allow entry, an exemption, and a release into its exact key, and
	// refuses the policy when a rule refuses a version; Decide keys the requested version both ways and compares
	// each entry in its own form. A deny key may join spellings that are separate versions upstream, because a deny
	// entry that meets more blocks more; an exact key must name the one version the client resolves. Nil makes
	// Merge fail.
	DenyKey           VersionKey
	ExactKey          VersionKey
	Cooldown          *time.Duration
	DryRun            *DryRun
	InstallScripts    InstallScripts
	Deny              []Entry
	Allow             []Entry
	PrivateNamespaces []string
}

// MirrorLayer holds the settings and entries of one mirror.
type MirrorLayer struct {
	Cooldown       *time.Duration
	DryRun         *DryRun
	InstallScripts InstallScripts
	Deny           []Entry
	Allow          []Entry
	Exemptions     []Grant
	// ServePrivateNamespaces is policy.serve_private_namespaces: the namespaces of the package type this mirror
	// serves.
	ServePrivateNamespaces []string
	MalwareReleases        []Grant
	// AllowExternalSources is policy.external_sources = "allow" with its reason and owner (decision 0044). Nil is
	// the default, "block". Only a mirror of npm or Cargo can set it.
	AllowExternalSources *Opening
}

// PackageLayer holds the settings of one package on the mirror. The cooldown is the only setting on this level.
type PackageLayer struct {
	Package  string
	Cooldown *time.Duration
}

// Layers is the stored policy of one mirror with the levels it inherits from.
type Layers struct {
	Global   Global
	Type     TypeLayer
	Mirror   MirrorLayer
	Packages []PackageLayer
}

// Policy is the merged policy of one mirror. Only Merge builds one; the zero value blocks every version with
// policy-unavailable.
type Policy struct {
	valid               bool
	kind                TypeKind
	cooldown            time.Duration
	packageCooldown     map[string]time.Duration
	dryRun              DryRun
	installScripts      InstallScripts
	deny                entryIndex
	allow               entryIndex
	exemptions          []Grant
	privateNamespaces   []string
	servedNamespaces    []string
	releases            []Grant
	allowMalwareRelease bool
	allowExternal       bool
	feedMaxAge          time.Duration
	normalize           Normalizer
	denyKey             VersionKey
	exactKey            VersionKey
}

// The defaults of the global level, from docs/concepts/03-security-defaults.md: the cooldown of decision 0005 and the
// starting value of feed.max_age.
const (
	DefaultCooldown   = 3 * 24 * time.Hour
	DefaultFeedMaxAge = 24 * time.Hour
)

// DefaultGlobal returns the global level with the default values: a cooldown of 3 days, dry run off, releases of
// reported versions off.
func DefaultGlobal() Global {
	cooldown := DefaultCooldown
	return Global{
		Cooldown:   &cooldown,
		DryRun:     &DryRun{},
		FeedMaxAge: DefaultFeedMaxAge,
	}
}

// Merge applies the inheritance rules of the policy model to the layers of one mirror. A setting comes from the
// first level that has it, looked up on the package, the mirror, the package type, and the global level. Entries of
// all levels add up. Every name is normalized by the normalizer of the package type first. Merge fails on any value
// it cannot read; the caller then decides with a nil policy, which blocks.
func Merge(l Layers) (*Policy, error) {
	l, err := normalizeLayers(l)
	if err != nil {
		return nil, err
	}
	if err := validate(l); err != nil {
		return nil, err
	}
	p := &Policy{
		valid:               true,
		kind:                l.Type.Kind,
		packageCooldown:     map[string]time.Duration{},
		deny:                entryIndex{}.with(concat(l.Type.Deny, l.Mirror.Deny)),
		allow:               entryIndex{}.with(concat(l.Type.Allow, l.Mirror.Allow)),
		exemptions:          l.Mirror.Exemptions,
		privateNamespaces:   l.Type.PrivateNamespaces,
		servedNamespaces:    l.Mirror.ServePrivateNamespaces,
		releases:            l.Mirror.MalwareReleases,
		allowMalwareRelease: l.Global.AllowMalwareRelease,
		allowExternal:       l.Mirror.AllowExternalSources != nil,
		feedMaxAge:          l.Global.FeedMaxAge,
		normalize:           l.Type.Normalize,
		denyKey:             l.Type.DenyKey,
		exactKey:            l.Type.ExactKey,
	}
	if l.Type.Kind != TypeWithoutCooldown {
		p.cooldown = *first(l.Mirror.Cooldown, l.Type.Cooldown, l.Global.Cooldown)
		for _, pkg := range l.Packages {
			if pkg.Cooldown != nil {
				p.packageCooldown[pkg.Package] = *pkg.Cooldown
			}
		}
	}
	if d := first(l.Mirror.DryRun, l.Type.DryRun, l.Global.DryRun); d != nil {
		p.dryRun = *d
	}
	// Stricter only: a mirror cannot go back to "flag" when its package type blocks.
	p.installScripts = ScriptsFlag
	if l.Type.InstallScripts == ScriptsBlock || l.Mirror.InstallScripts == ScriptsBlock {
		p.installScripts = ScriptsBlock
	}
	return p, nil
}

// concat joins the lists of two levels into a new slice. normalizeLayers already copied them, so a later change by
// the caller does not change the policy.
func concat[T any](parts ...[]T) []T {
	var out []T
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

// first returns the value of the first level that has one, or nil.
func first[T any](values ...*T) *T {
	for _, v := range values {
		if v != nil {
			return v
		}
	}
	return nil
}

// cooldownFor returns the effective cooldown of a package: the package level first, then the merged value of the
// mirror.
func (p *Policy) cooldownFor(pkg string) time.Duration {
	if d, ok := p.packageCooldown[pkg]; ok {
		return d
	}
	return p.cooldown
}

// TagCooldown returns how long a tag of the OCI repository pkg keeps the digest it served after the upstream moved
// it: the effective cooldown, 0 when dry run is on at now, which serves the move at once and keeps the audit log
// entry. It is 0 for every type but OCI.
func (p *Policy) TagCooldown(pkg string, now time.Time) time.Duration {
	if p.kind != TypeOCI || p.dryRunActive(now) {
		return 0
	}
	return p.cooldownFor(pkg)
}

// dryRunActive reports whether dry run is on at now. From the end time on the mirror blocks as with dry run off.
func (p *Policy) dryRunActive(now time.Time) bool {
	return p.dryRun.On && (p.dryRun.Never || now.Before(p.dryRun.Until))
}
