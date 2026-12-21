// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"slices"
	"strings"
	"time"
)

// Decide walks checks 0 to 9 of the policy model for one version and returns the result of the first check that
// gives one. It runs the checks of DecideName first, so a name is decided the same way with or without the facts
// of the upstream. Names are compared in their normalized form only: the caller passes the package name normalized
// by the rule of the package type, and a name that rule would change or refuse blocks. Versions are compared by
// their keys (see TypeLayer.DenyKey and TypeLayer.ExactKey); a version a rule of the package type refuses blocks. Every input it cannot use
// blocks with the reason of its check.
func Decide(in Input) Decision {
	name := NameInput{Now: in.Now, Confirmation: in.Confirmation, Policy: in.Policy, Package: in.Version.Package}
	if d, done := DecideName(name); done {
		return d
	}
	// The rest of check 0: a later check that lacks its input cannot finish.
	v := in.Version
	if v.Version == "" || v.Hash == HashUnknown || v.Hash > HashFirstSeen {
		return block(CodePolicyUnavailable, 0)
	}
	denyKey, err := in.Policy.denyKey(v.Version)
	if err != nil || denyKey == "" {
		return block(CodePolicyUnavailable, 0)
	}
	exactKey, err := in.Policy.exactKey(v.Version)
	if err != nil || exactKey == "" {
		return block(CodePolicyUnavailable, 0)
	}
	in.Version.Version = exactKey
	w := walk{in: in, p: in.Policy, denyKey: denyKey}
	if d, done := w.beforeAge(); done {
		return d
	}
	d := w.age()
	// A serve decision for a released version carries malware-release in place of the code it would have had.
	if w.released && d.Action == ActionServe {
		d.Code = CodeMalwareRelease
	}
	return d
}

// DecideName runs the checks that need no fact of the upstream: check 0, check 1, and the deny entries that name a
// whole package or a name prefix. The core calls it before it asks an upstream, so a name in a private namespace
// is never sent there. It returns false when the name passed and Decide must run for each version.
func DecideName(in NameInput) (Decision, bool) {
	c := in.Confirmation
	if !c.Held || c.Age < 0 || c.MaxAge < 0 || c.Age > c.MaxAge {
		return Decision{Action: ActionNone, Code: CodeNoQuorum}, true
	}
	p := in.Policy
	if p == nil || !p.valid || in.Now.IsZero() || !p.isNormalized(in.Package) {
		return block(CodePolicyUnavailable, 0), true
	}
	if p.privateBlocked(in.Package) {
		return block(CodePrivateNamespace, 1), true
	}
	if p.denied(in.Package, "") {
		return block(CodeDenyList, 2), true
	}
	return Decision{}, false
}

// walk holds the state of one walk through checks 2 to 9. in.Version.Version is the exact key of the version, and
// denyKey its deny key.
type walk struct {
	in       Input
	p        *Policy
	denyKey  string
	released bool
}

func block(code Code, check int) Decision {
	return Decision{Action: ActionBlock, Code: code, Check: check}
}

func serve(code Code, check int) Decision {
	return Decision{Action: ActionServe, Code: code, Check: check}
}

// beforeAge runs checks 2 to 5; DecideName ran check 1. Nothing lifts them: no allow entry, no exemption, and no dry
// run. Within check 5 the install script block comes first, in the order of the policy model.
func (w *walk) beforeAge() (Decision, bool) {
	v := w.in.Version
	if w.p.denied(v.Package, w.denyKey) {
		return block(CodeDenyList, 2), true
	}
	if d, done := w.feed(); done {
		return d, true
	}
	switch v.Hash {
	case HashMissing:
		return block(CodeHashMissing, 4), true
	case HashMismatch:
		d := block(CodeHashMismatch, 4)
		d.Alert = true
		return d, true
	}
	if w.p.kind == TypeNPM && v.InstallScript && w.p.installScripts == ScriptsBlock {
		return block(CodeInstallScript, 5), true
	}
	// The fact blocks on every package type: only npm and Cargo adapters set it, and only their mirrors can allow
	// it, so a fact from another type has no setting that lets it through.
	if v.ExternalSources && !w.p.allowExternal {
		return block(CodeExternalSource, 5), true
	}
	return Decision{}, false
}

// feed is check 3. A listed version blocks unless a release of it is in force. Feed data that is missing, unknown,
// older than the maximum feed age, or read in the future blocks the version too, released or not: a mirror serves
// nothing while the feed data is unavailable.
func (w *walk) feed() (Decision, bool) {
	f, now, v := w.in.Feed, w.in.Now, w.in.Version
	if f.Status == FeedListed {
		released, voided := w.p.releasedAt(v.Package, v.Version, now, f.Reports)
		if !released {
			d := block(CodeMalware, 3)
			d.Quarantine, d.Alert = true, voided
			return d, true
		}
		w.released = true
	}
	age := now.Sub(f.ReadAt)
	if f.Status == FeedUnknown || f.Status > FeedListed || f.ReadAt.IsZero() || age < 0 || age > w.p.feedMaxAge {
		return block(CodeFeedUnavailable, 3), true
	}
	return Decision{}, false
}

// age runs checks 6 to 9, the age checks. They run only when the effective cooldown is greater than 0; otherwise
// the walk ends after the last check that ran with serve ok.
func (w *walk) age() Decision {
	v, now := w.in.Version, w.in.Now
	cooldown := w.p.cooldownFor(v.Package)
	if cooldown == 0 {
		if w.p.kind.hasCheckFive() {
			return serve(CodeOK, 5)
		}
		return serve(CodeOK, 4)
	}
	if w.p.allowed(v.Package, v.Version) {
		return serve(CodeAllowList, 6)
	}
	if w.p.exempt(v.Package, v.Version, now) {
		return serve(CodeExemption, 7)
	}
	if !v.PublishedKnown || v.Published.IsZero() {
		return w.blockUnlessDryRun(CodePublishTimeMissing, 8, time.Time{})
	}
	// The age is counted in whole seconds and the cooldown is a whole number of seconds (Merge checks it), so
	// "age >= cooldown" is "now >= published + cooldown". A publish time in the future gives a negative age.
	until := v.Published.Add(cooldown)
	if now.Before(until) {
		return w.blockUnlessDryRun(CodeCooldownActive, 9, until)
	}
	return serve(CodeOK, 9)
}

// blockUnlessDryRun is the result of check 8 or 9 when it finds a block: dry run serves and keeps the code it did
// not apply for the audit log.
func (w *walk) blockUnlessDryRun(code Code, check int, until time.Time) Decision {
	d := block(code, check)
	if w.p.dryRunActive(w.in.Now) {
		d = serve(CodeDryRun, check)
		d.WouldBlock = code
	}
	d.Until = until
	return d
}

// matchName reports whether name is pattern, or starts with the prefix of a pattern with a trailing "*".
func matchName(pattern, name string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(name, prefix)
	}
	return pattern == name
}

// privateBlocked is check 1. The name is blocked when it is in a private namespace of the package type that this
// mirror is not named for. When the name is in several namespaces, the mirror must be named for each of them.
func (p *Policy) privateBlocked(pkg string) bool {
	for _, ns := range p.privateNamespaces {
		if matchName(ns, pkg) && !contains(p.servedNamespaces, ns) {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// matchEntry reports whether an allow entry names the version: the package with every version, or the package
// with one exact version key. An empty version matches only the entries for every version.
func matchEntry(e Entry, pkg, version string) bool {
	return matchName(e.Package, pkg) && (e.Version == "" || e.Version == version)
}

// denied reports whether a deny entry names the version, with the variants of matchDenyVersion. An empty version
// matches only the entries for every version.
func (p *Policy) denied(pkg, version string) bool {
	return p.deny.any(pkg, func(e Entry) bool {
		return matchName(e.Package, pkg) && (e.Version == "" || version != "" && matchDenyVersion(e.Version, version))
	})
}

func (p *Policy) allowed(pkg, version string) bool {
	return p.allow.any(pkg, func(e Entry) bool { return matchEntry(e, pkg, version) })
}

// activeGrant reports whether a grant names the exact version and has not expired. At the expiry time it has.
func activeGrant(grants []Grant, pkg, version string, now time.Time) bool {
	for _, g := range grants {
		if g.Package == pkg && g.Version == version && now.Before(g.Expires) {
			return true
		}
	}
	return false
}

func (p *Policy) exempt(pkg, version string, now time.Time) bool {
	return activeGrant(p.exemptions, pkg, version, now)
}

// releasedAt reports whether a release of the exact version is in force: it counts only while
// policy.allow_malware_release is on. A release of the database counts only while the feed lists the version for
// reports that it answered, each of them: a new report ends its effect, because the person who released the
// version never saw it. voided is true when a new report ended a release that would be in force otherwise: the
// block then raises the alert malware-release-voided (docs/concepts/12-alerts-and-metrics.md).
func (p *Policy) releasedAt(pkg, version string, now time.Time, reports []string) (released, voided bool) {
	if !p.allowMalwareRelease {
		return false, false
	}
	for _, g := range p.releases {
		if g.Package != pkg || g.Version != version || !now.Before(g.Expires) {
			continue
		}
		if answers(g, reports) {
			return true, false
		}
		voided = true
	}
	return false, voided
}

// answers reports whether the release g answers every report of the feed. A release of the config file has no
// reports and answers any; a release of the database answers none when the feed names no id.
func answers(g Grant, reports []string) bool {
	if g.Reports == nil {
		return true
	}
	if len(reports) == 0 {
		return false
	}
	for _, r := range reports {
		if !slices.Contains(g.Reports, r) {
			return false
		}
	}
	return true
}
