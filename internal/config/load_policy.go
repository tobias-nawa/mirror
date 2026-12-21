// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// levelKind is the level of a [policy] or [cache] table (docs/use/config-reference.md, Levels).
type levelKind int

const (
	levelGlobal levelKind = iota
	levelType
	levelMirror
	levelPackage
)

// level is where a policy table stands: its kind, the package type below the global level, the mirror at the mirror
// level, and the cooldown in force at the level above, which a shorter cooldown needs a reason against.
type level struct {
	kind   levelKind
	typ    string
	mirror string
	above  time.Duration
}

var policyKeys = withPairs([]string{
	"cooldown", "dry_run", "dry_run_until", "install_scripts", "reason", "allow", "deny", "serve_private_namespaces",
	"allow_malware_release", "approve_own_request", "exemption_max_lifetime", "external_sources",
	"malware_release_max_lifetime",
}, policyOpeners)

// policyLevels is the table of docs/use/config-reference.md, Policy: the levels where each key may stand, in the
// order global, package type, mirror, package. The reason and the owner of an opener stand where the opener does.
var policyLevels = func() map[string][4]bool {
	m := map[string][4]bool{
		"cooldown":                     {true, true, true, true},
		"dry_run":                      {true, true, true, false},
		"dry_run_until":                {true, true, true, false},
		"reason":                       {true, true, true, true},
		"install_scripts":              {false, true, true, false},
		"allow":                        {false, true, true, false},
		"deny":                         {false, true, true, false},
		"serve_private_namespaces":     {false, false, true, false},
		"allow_malware_release":        {true, false, false, false},
		"approve_own_request":          {true, false, false, false},
		"exemption_max_lifetime":       {true, false, false, false},
		"malware_release_max_lifetime": {true, false, false, false},
		"external_sources":             {false, false, true, false},
	}
	for _, k := range policyOpeners {
		for _, suffix := range pairSuffixes {
			m[k+suffix] = m[k]
		}
	}
	return m
}()

// loadPolicyTable reads the policy table under key of r, if the file has it.
func (l *loader) loadPolicyTable(r tbl, key string, lv level, dst *Policy) {
	if p, ok := r.sub(key); ok {
		l.loadPolicy(p, lv, dst)
	}
}

func (l *loader) loadPolicy(r tbl, lv level, dst *Policy) {
	r.keys(policyKeys...)
	ok := r.policyLevel(lv)
	if ok["cooldown"] {
		r.optDuration("cooldown", span{}, &dst.Cooldown)
	}
	if ok["dry_run"] {
		r.optBool("dry_run", &dst.DryRun)
		r.dryRunUntil(&dst.DryRunUntil)
	}
	if ok["install_scripts"] {
		r.oneOf("install_scripts", &dst.InstallScripts, "flag", "block")
	}
	if ok["external_sources"] {
		r.oneOf("external_sources", &dst.ExternalSources, "block", "allow")
	}
	if v, set := r.str("reason"); set {
		if strings.TrimSpace(v) == "" {
			r.fail("reason", "must not be empty. Say why the table relaxes the policy.")
		}
		dst.Reason = v
	}
	if ok["allow"] {
		dst.Allow = r.rules("allow", false)
		dst.Deny = r.rules("deny", true)
	}
	if ok["serve_private_namespaces"] {
		dst.ServePrivateNamespaces = l.servePrivate(r, lv)
	}
	if ok["allow_malware_release"] {
		r.optBool("allow_malware_release", &dst.AllowMalwareRelease)
		r.optBool("approve_own_request", &dst.ApproveOwnRequest)
		// Decision 0071: at least an hour, so an exemption outlives its approval; at most a year, as a token.
		r.optDuration("exemption_max_lifetime", span{min: time.Hour, max: 365 * day}, &dst.ExemptionMaxLifetime)
		r.optDuration("malware_release_max_lifetime", span{min: time.Hour, max: 90 * day},
			&dst.MalwareReleaseMaxLifetime)
	}
	r.policyRules(lv, dst)
	r.policyOpeners(ok, dst)
}

// policyOpeners reads the reason and the owner of each key of the table that opens a strict default and that its
// level allows.
func (r tbl) policyOpeners(ok map[string]bool, p *Policy) {
	for _, o := range p.openings() {
		if ok[o.key] {
			r.opener(o)
		}
	}
}

// policyLevel reports each key that the table has and that its level does not allow, and returns the keys the
// level allows. A key at the wrong level stops the start: it would look like a rule and change nothing.
func (r tbl) policyLevel(lv level) map[string]bool {
	allowed := map[string]bool{}
	for k, levels := range policyLevels {
		allowed[k] = levels[lv.kind] && typeRefusal(k, lv) == ""
	}
	for _, k := range r.t.Keys() {
		levels, known := policyLevels[k]
		switch {
		case !known || allowed[k]:
		case levels[lv.kind]:
			r.fail(k, "%s", typeRefusal(k, lv))
		default:
			r.fail(k, "is not allowed at this level. The table of levels under Policy in the config reference "+
				"says where it can stand.")
		}
	}
	return allowed
}

// typeRefusal returns the message for a policy key that the package type of a level below the global one does not
// have, or "" when the type has it. The global level holds every type.
func typeRefusal(key string, lv level) string {
	if lv.kind == levelGlobal {
		return ""
	}
	cooldown := slices.Contains(typesWithCooldown, lv.typ)
	switch pairBase(key) {
	case "cooldown":
		if !cooldown {
			return fmt.Sprintf("is not allowed: the package type %s has no cooldown. Remove the key.", lv.typ)
		}
	case "dry_run", "dry_run_until":
		// A dry run changes only the publish time check and the cooldown, so for these types it would look like
		// a setting and change nothing.
		if !cooldown {
			return fmt.Sprintf("is not allowed: the package type %s has no cooldown, and a dry run changes only "+
				"the cooldown. Remove the key.", lv.typ)
		}
	case "install_scripts":
		if lv.typ != "npm" {
			return "is not allowed: only the package type npm has install scripts. Remove the key."
		}
	case "external_sources":
		if lv.typ != "npm" && lv.typ != "cargo" {
			return "is not allowed: only the package types npm and cargo check dependencies from outside the " +
				"registry. Remove the key."
		}
	}
	return ""
}

// dryRunUntil reads policy.dry_run_until: a time, or "never".
func (r tbl) dryRunUntil(dst **DryRunEnd) {
	v, ok := r.str("dry_run_until")
	if !ok {
		return
	}
	if v == "never" {
		*dst = &DryRunEnd{Never: true}
		return
	}
	t, ok := parseTime(v)
	if !ok {
		r.fail("dry_run_until", `must be a time with a zone, such as "2026-12-31T00:00:00Z", or "never".`)
		return
	}
	*dst = &DryRunEnd{Time: t}
}

// policyRules checks the keys of one policy table that must fit together.
func (r tbl) policyRules(lv level, p *Policy) {
	dryRun := p.DryRun != nil && *p.DryRun && r.t.Has("dry_run")
	switch {
	case dryRun && p.DryRunUntil == nil:
		r.fail("dry_run", "is true and dry_run_until is not set. Add the end of the dry run, or \"never\".")
	case !dryRun && r.t.Has("dry_run_until"):
		r.fail("dry_run_until", "is set without dry_run = true. Remove the key, or set dry_run = true.")
	}
	if r.t.Has("reason") {
		return
	}
	switch {
	case dryRun:
		r.fail("dry_run", "is true and the table has no reason. Add reason = \"...\": a relaxed rule must say why.")
	case p.Cooldown != nil && r.t.Has("cooldown") && *p.Cooldown < lv.above:
		r.fail("cooldown", "is shorter than %q, the cooldown of the level above, and the table has no reason. "+
			"Add reason = \"...\": a relaxed rule must say why.", formatDuration(lv.above))
	}
}

// rules reads the [[allow]] or [[deny]] entries of a policy table. Only a deny entry may name a prefix.
func (r tbl) rules(key string, deny bool) []Rule {
	list, ok, err := r.t.Tables(key)
	if err != nil || !ok {
		r.l.add(err)
		return nil
	}
	var out []Rule
	for i, t := range list {
		e := tbl{l: r.l, t: t, path: fmt.Sprintf("%s.%s[%d]", r.path, key, i), name: join(r.name, key)}
		e.keys("package", "version", "reason")
		rule := Rule{Package: e.required("package"), Reason: e.required("reason"), pos: t.Pos()}
		rule.Version, _ = e.str("version")
		prefix := strings.HasSuffix(rule.Package, "*")
		switch {
		case rule.Package == "":
		case !isASCII(rule.Package):
			e.fail("package", "has a character outside ASCII. No package type takes one, and a look-alike letter "+
				"matches no real package: an entry that names no package fails instead of blocking nothing. Write "+
				"the name as the client sends it.")
		case !validName(rule.Package, deny):
			e.fail("package", "must be a package name without spaces; only a deny entry may end in * for a prefix.")
		case prefix && e.t.Has("version"):
			e.fail("version", "is not allowed with a prefix. Name one package, or remove the version.")
		}
		if e.t.Has("version") && !validVersion(rule.Version) {
			e.fail("version", "must be one exact version, without a range or a pattern.")
		}
		out = append(out, rule)
	}
	return out
}

// validName reports whether s is a package name, or with prefix true also a prefix: at least one character and a
// "*" at the end. A "*" anywhere else is refused.
func validName(s string, prefix bool) bool {
	base, isPrefix := strings.CutSuffix(s, "*")
	if isPrefix && (!prefix || base == "") {
		return false
	}
	return validPackageName(base) && !strings.Contains(base, "*")
}

// asciiName refuses a package name with a character outside ASCII: no package type that mirror serves takes one,
// and a look-alike letter matches no real package, so a name that blocks or opens nothing fails instead.
func (l *loader) asciiName(pos Pos, name string) {
	if !isASCII(name) {
		l.add(&Error{File: l.file, Pos: pos, Msg: "the package name has a character outside ASCII. No package " +
			"type takes one, and a look-alike letter matches no real package. Write the name as the client sends it."})
	}
}

// servePrivate reads policy.serve_private_namespaces of a mirror. Each entry must be a private namespace of the
// type of the mirror, written the same way, and no two mirrors may serve the same one (decision 0029).
func (l *loader) servePrivate(r tbl, lv level) []string {
	v, ok := r.list("serve_private_namespaces")
	if !ok {
		return nil
	}
	declared := l.s.Types[lv.typ].PrivateNamespaces
	for _, ns := range v {
		if !slices.Contains(declared, ns) {
			r.fail("serve_private_namespaces", "names an entry that types.%s.private_namespaces does not hold. "+
				"Write it exactly as there.", lv.typ)
			return v
		}
		k := lv.typ + "\x00" + ns
		if other, taken := l.served[k]; taken {
			r.fail("serve_private_namespaces", "names an entry that the mirror %s serves too. One mirror serves "+
				"a namespace; remove the entry from one of them.", other)
			return v
		}
		l.served[k] = lv.mirror
	}
	return v
}
