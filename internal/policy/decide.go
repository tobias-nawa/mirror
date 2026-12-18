// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"strings"
	"time"
)

// Decide walks checks 0 to 9 of the policy model for one version and returns the result of the first check that
// gives one. Every input it cannot use blocks with the reason of its check.
func Decide(in Input) Decision {
	if d, done := checkZero(in); done {
		return d
	}
	w := walk{in: in, p: in.Policy}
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

// walk holds the state of one walk through checks 1 to 9.
type walk struct {
	in       Input
	p        *Policy
	released bool
}

func block(code Code, check int) Decision {
	return Decision{Action: ActionBlock, Code: code, Check: check}
}

func serve(code Code, check int) Decision {
	return Decision{Action: ActionServe, Code: code, Check: check}
}

// checkZero is check 0. A node without a fresh confirmation decides nothing. A policy that cannot be read, or an
// input that a later check needs and does not have, blocks with policy-unavailable.
func checkZero(in Input) (Decision, bool) {
	c := in.Confirmation
	if !c.Held || c.Age < 0 {
		return Decision{Action: ActionNone, Code: CodeNoQuorum}, true
	}
	p := in.Policy
	if p == nil || !p.valid {
		return block(CodePolicyUnavailable, 0), true
	}
	if c.Age > p.confirmationMaxAge {
		return Decision{Action: ActionNone, Code: CodeNoQuorum}, true
	}
	v := in.Version
	if in.Now.IsZero() || v.Package == "" || v.Version == "" || v.Hash == HashUnknown || v.Hash > HashFirstSeen {
		return block(CodePolicyUnavailable, 0), true
	}
	return Decision{}, false
}

// beforeAge runs checks 1 to 5. Nothing lifts them: no allow entry, no exemption, and no dry run.
func (w *walk) beforeAge() (Decision, bool) {
	v := w.in.Version
	if w.p.privateBlocked(v.Package) {
		return block(CodePrivateNamespace, 1), true
	}
	if w.p.denied(v.Package, v.Version) {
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
	return Decision{}, false
}

// feed is check 3. A listed version blocks unless a release of it is in force. Feed data that is missing, unknown,
// older than the maximum feed age, or read in the future blocks the version too, released or not: a mirror serves
// nothing while the feed data is unavailable.
func (w *walk) feed() (Decision, bool) {
	f, now, v := w.in.Feed, w.in.Now, w.in.Version
	if f.Status == FeedListed {
		if !w.p.releasedAt(v.Package, v.Version, now) {
			d := block(CodeMalware, 3)
			d.Quarantine = true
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
		if w.p.kind == TypeNPM {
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

// matchEntry reports whether an entry names the version: the package or a prefix with every version, or the
// package with one exact version.
func matchEntry(e Entry, pkg, version string) bool {
	return matchName(e.Package, pkg) && (e.Version == "" || e.Version == version)
}

func (p *Policy) denied(pkg, version string) bool {
	for _, e := range p.deny {
		if matchEntry(e, pkg, version) {
			return true
		}
	}
	return false
}

func (p *Policy) allowed(pkg, version string) bool {
	for _, e := range p.allow {
		if matchEntry(e, pkg, version) {
			return true
		}
	}
	return false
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
// policy.allow_malware_release is on.
func (p *Policy) releasedAt(pkg, version string, now time.Time) bool {
	return p.allowMalwareRelease && activeGrant(p.releases, pkg, version, now)
}
