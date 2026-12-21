// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package settings

import (
	"errors"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

// checkReasons applies the reason rules of docs/concepts/08-api.md, "Changes": a change of a policy level that
// relaxes it needs <level>.policy.reason in the same request, a longer feed.max_age needs policy.reason, and a key
// that opens a strict default anew needs its own <key>_reason and <key>_owner in the same request. Each of them
// must be a text that is not empty: null or "" does not count. A member that leaves the value in force as it was
// relaxes nothing.
func checkReasons(old, next *config.Settings, members []Member) error {
	texts := map[string]bool{}
	for _, m := range members {
		k, _ := config.ParseKey(m.Path)
		s, ok := m.Value.(string)
		texts[k.Path] = ok && strings.TrimSpace(s) != ""
	}
	changed := map[string]bool{}
	for _, d := range config.Diff(old, next) {
		changed[d.Key] = true
	}
	for _, m := range members {
		k, _ := config.ParseKey(m.Path)
		reason, relaxed := relaxedBy(old, next, k)
		if !relaxed || !changed[k.Path] || texts[reason] {
			continue
		}
		return service.Invalid(pointerOf(k), "the change relaxes a strict setting, so it needs "+reason+
			" with a text in the same request")
	}
	return checkOpened(old, next, texts)
}

// checkOpened refuses a key that opens a strict default anew without its own reason and owner, each a text in the
// request.
func checkOpened(old, next *config.Settings, texts map[string]bool) error {
	before := map[string]string{}
	for _, o := range old.Opened() {
		before[o.Key] = o.Value
	}
	for _, o := range next.Opened() {
		if v, ok := before[o.Key]; ok && v == o.Value || o.Reason == "" && o.Owner == "" {
			continue
		}
		if !texts[o.Key+"_reason"] || !texts[o.Key+"_owner"] {
			return service.InvalidBody(o.Key + " opens a strict default, so the request needs " + o.Key +
				"_reason and " + o.Key + "_owner, each with a text")
		}
	}
	return nil
}

// relaxedBy reports whether the change of k from old to next relaxes a strict setting, and names the member that
// must give the reason.
func relaxedBy(old, next *config.Settings, k config.Key) (string, bool) {
	if k.Path == "feed.max_age" {
		// A longer age serves longer on feed data that may miss a report (docs/concepts/03-security-defaults.md).
		return "policy.reason", next.Feed.MaxAge > old.Feed.MaxAge
	}
	level, ok := policyLevel(k)
	if !ok {
		return "", false
	}
	return joinNames(level, "policy", "reason"), relaxes(old.PolicyAt(level), next.PolicyAt(level),
		k.Names[len(k.Names)-1])
}

// joinNames writes level, then names, as a key path.
func joinNames(level []string, names ...string) string {
	parts := make([]string, 0, len(level)+len(names))
	for _, n := range append(slices.Clone(level), names...) {
		parts = append(parts, config.QuoteKey(n))
	}
	return strings.Join(parts, ".")
}

// policyLevel returns the names of the level of a key of a [policy] table, before "policy".
func policyLevel(k config.Key) ([]string, bool) {
	for i, n := range k.Names[:len(k.Names)-1] {
		if n == "policy" {
			return k.Names[:i], true
		}
	}
	return nil, false
}

// ownReason are the keys of a policy table that open a strict default with a reason and an owner of their own,
// which checkReasons asks for in place of policy.reason (decisions 0029 and 0044).
var ownReason = map[string]bool{"serve_private_namespaces": true, "allow_malware_release": true,
	"approve_own_request": true, "external_sources": true}

// readFailed passes a problem on and makes any other error of a read internal.
func (o *Ops) readFailed(err error) error {
	var p *service.Problem
	if errors.As(err, &p) {
		return err
	}
	return o.api.ReadFailed("the pins", err)
}

// relaxes reports whether the change of the key name of a policy table, from old to next, can let more through.
// Only a change that clearly tightens is free: a longer cooldown, dry_run off, and install_scripts block. Any
// other change of a key that decides, and the removal of one, counts as relaxing. The reason, owner, and texts do
// not decide.
func relaxes(old, next *config.Policy, name string) bool {
	if strings.HasSuffix(name, "reason") || strings.HasSuffix(name, "_owner") || ownReason[name] {
		return false
	}
	if next == nil {
		return true
	}
	switch name {
	case "cooldown":
		return next.Cooldown == nil || old == nil || old.Cooldown == nil || *next.Cooldown < *old.Cooldown
	case "dry_run":
		return next.DryRun == nil || *next.DryRun
	case "install_scripts":
		return next.InstallScripts != "block"
	}
	return true
}
